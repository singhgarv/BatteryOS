"""R2.4 trust-aware analysis boundary for baseline, intelligence and policy.

This module adds secure, explicitly trust-aware entry points without changing
legacy Phase 1-6 APIs. Trust state is an immutable value object whose trusted
host-observation flags are init=False and always false in R2.4; external
provenance is validated and conservatively sanitized before legacy Phase 3/5/6
calculations are called on defensive copies.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
import copy
from types import MappingProxyType
from typing import Any

from batteryos.baseline import (
    BaselineRequirements,
    build_baseline_dataset,
    compare_run_to_baseline,
)
from batteryos.intelligence import (
    CONFIDENCE_HIGH,
    CONFIDENCE_MEDIUM,
    IntelligenceThresholds,
    analyze_battery_run,
)
from batteryos.policy import (
    OperatingConstraints,
    PolicyState,
    PolicyThresholds,
    UserPreferences,
    evaluate_policy,
)
from batteryos.reporting.provenance_trust import (
    ATTESTATION_STATUS_UNAVAILABLE,
    TRUST_LEVEL_EXTERNAL_CLAIM,
    TRUST_LEVEL_UNAVAILABLE,
    TRUST_LEVEL_VALIDATED_CLASSIFICATION,
    TRUST_NOTE,
    ClaimFinding,
    build_external_trust_summary,
    combine_trust_summaries,
    forbidden_claim_findings,
    inspect_external_claims,
    kernel_claim_findings,
    sanitize_kernel_reported_claims,
)

ANALYSIS_BOUNDARY = "trust_aware_analysis"
_TRUSTED_EVIDENCE_QUALITY = frozenset({CONFIDENCE_HIGH, CONFIDENCE_MEDIUM})


class TrustBoundaryError(ValueError):
    """Structured rejection raised by a trust-aware analysis entry point."""

    def __init__(
        self,
        message: str,
        *,
        code: str | None = None,
        path: str | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.path = path


def _deep_freeze(value: Any) -> Any:
    if isinstance(value, Mapping):
        return MappingProxyType(
            {str(key): _deep_freeze(item) for key, item in value.items()}
        )
    if isinstance(value, (list, tuple)):
        return tuple(_deep_freeze(item) for item in value)
    if isinstance(value, (set, frozenset)):
        return frozenset(_deep_freeze(item) for item in value)
    return copy.deepcopy(value)


def _deep_thaw(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _deep_thaw(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_deep_thaw(item) for item in value]
    if isinstance(value, (set, frozenset)):
        return [_deep_thaw(item) for item in value]
    return copy.deepcopy(value)


def _freeze_claims(claims: Any) -> tuple[Mapping[str, Any], ...]:
    frozen: list[Mapping[str, Any]] = []
    if not isinstance(claims, (list, tuple)):
        return ()
    for claim in claims:
        if not isinstance(claim, Mapping):
            continue
        frozen.append(_deep_freeze(claim))
    return tuple(frozen)


@dataclass(frozen=True, slots=True)
class AnalysisTrustState:
    """Immutable trust classification carried by trust-aware analysis APIs."""

    trust_level: str = TRUST_LEVEL_EXTERNAL_CLAIM
    classification_status: str = TRUST_LEVEL_VALIDATED_CLASSIFICATION
    attestation_status: str = ATTESTATION_STATUS_UNAVAILABLE
    claimed_kernel_reported: bool = False
    original_claimed_provenance_classes: tuple[str, ...] = ()
    unverified_claims: tuple[Mapping[str, Any], ...] = ()
    unverified_claim_count: int = 0
    unverified_claims_truncated: bool = False
    source_note: str = TRUST_NOTE
    input_kind: str | None = None
    reason: str | None = None
    trusted_host_observation: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    hardware_access_performed: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    host_access_verified: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    trusted_host_attestation_available: bool = field(default=False, init=False)
    analysis_boundary: str = field(default=ANALYSIS_BOUNDARY, init=False)


    def __post_init__(self) -> None:
        if self.trust_level not in {
            TRUST_LEVEL_EXTERNAL_CLAIM,
            TRUST_LEVEL_UNAVAILABLE,
        }:
            raise ValueError(
                "trust_level cannot assert trusted host observation; "
                "trusted_host_observation is unavailable"
            )
        if self.classification_status not in {
            TRUST_LEVEL_VALIDATED_CLASSIFICATION,
            TRUST_LEVEL_UNAVAILABLE,
        }:
            raise ValueError("classification_status is not a valid external classification")
        if self.attestation_status != ATTESTATION_STATUS_UNAVAILABLE:
            raise ValueError("host-observation attestation is unavailable in this milestone")
        for flag in (
            self.trusted_host_observation,
            self.hardware_observed,
            self.hardware_access_performed,
            self.host_access_performed,
            self.host_access_verified,
            self.hardware_validated,
            self.trusted_host_attestation_available,
        ):
            if flag is not False:
                raise ValueError("trusted host-observation flags are invariant false")
        claims = _freeze_claims(self.unverified_claims)
        object.__setattr__(self, "unverified_claims", claims)
        object.__setattr__(
            self,
            "original_claimed_provenance_classes",
            tuple(
                str(value)
                for value in self.original_claimed_provenance_classes
                if isinstance(value, str)
            ),
        )
        object.__setattr__(
            self,
            "claimed_kernel_reported",
            bool(self.claimed_kernel_reported or claims),
        )
        object.__setattr__(
            self,
            "unverified_claim_count",
            max(int(self.unverified_claim_count or 0), len(claims)),
        )

    @classmethod
    def unavailable(
        cls,
        reason: str | None = None,
        *,
        input_kind: str | None = None,
    ) -> "AnalysisTrustState":
        return cls(
            trust_level=TRUST_LEVEL_UNAVAILABLE,
            classification_status=TRUST_LEVEL_UNAVAILABLE,
            attestation_status=ATTESTATION_STATUS_UNAVAILABLE,
            source_note=TRUST_NOTE,
            input_kind=input_kind,
            reason=reason,
        )

    @classmethod
    def external_evidence(
        cls,
        summary: Mapping[str, Any] | None = None,
        *,
        input_kind: str | None = None,
    ) -> "AnalysisTrustState":
        """Build an always-untrusted state from an external trust summary."""
        if isinstance(summary, Mapping) and summary.get("trust_level") == TRUST_LEVEL_UNAVAILABLE:
            reason = summary.get("reason")
            return cls.unavailable(
                str(reason) if reason is not None else None,
                input_kind=input_kind
                or (
                    summary.get("input_kind")
                    if isinstance(summary.get("input_kind"), str)
                    else None
                ),
            )
        summary = summary if isinstance(summary, Mapping) else {}
        claims = summary.get("unverified_claims")
        claim_count = summary.get("unverified_claim_count")
        if not isinstance(claim_count, int) or isinstance(claim_count, bool):
            claim_count = len(claims) if isinstance(claims, (list, tuple)) else 0
        original_classes = summary.get("original_claimed_provenance_classes")
        return cls(
            trust_level=TRUST_LEVEL_EXTERNAL_CLAIM,
            classification_status=TRUST_LEVEL_VALIDATED_CLASSIFICATION,
            attestation_status=ATTESTATION_STATUS_UNAVAILABLE,
            claimed_kernel_reported=summary.get("claimed_kernel_reported") is True,
            original_claimed_provenance_classes=tuple(
                original_classes if isinstance(original_classes, (list, tuple)) else ()
            ),
            unverified_claims=tuple(claims) if isinstance(claims, (list, tuple)) else (),
            unverified_claim_count=claim_count,
            unverified_claims_truncated=summary.get("unverified_claims_truncated") is True,
            source_note=(
                summary.get("source_note")
                if isinstance(summary.get("source_note"), str)
                else TRUST_NOTE
            ),
            input_kind=(
                input_kind
                if input_kind is not None
                else summary.get("input_kind")
                if isinstance(summary.get("input_kind"), str)
                else None
            ),
        )

    @classmethod
    def from_findings(
        cls,
        findings: tuple[ClaimFinding, ...] | list[ClaimFinding] = (),
        *,
        input_kind: str | None = None,
    ) -> "AnalysisTrustState":
        summary = build_external_trust_summary(findings, input_kind=input_kind)
        return cls.external_evidence(summary, input_kind=input_kind)

    @classmethod
    def combine(
        cls,
        parts: Mapping[str, "AnalysisTrustState | Mapping[str, Any] | None"]
        | Sequence["AnalysisTrustState"],
    ) -> "AnalysisTrustState":
        """Aggregate trust states; every combined state remains untrusted."""
        summaries: dict[str, Mapping[str, Any]] = {}
        if isinstance(parts, Mapping):
            for label, value in parts.items():
                if isinstance(value, AnalysisTrustState):
                    summaries[str(label)] = value.to_dict()
                elif isinstance(value, Mapping):
                    summaries[str(label)] = AnalysisTrustState.external_evidence(value).to_dict()
        else:
            for index, value in enumerate(parts):
                if isinstance(value, AnalysisTrustState):
                    summaries[f"evidence[{index}]"] = value.to_dict()
        if not summaries:
            return cls.unavailable("no trust states were supplied")
        return cls.external_evidence(combine_trust_summaries(summaries))

    @property
    def kernel_only_evidence_allowed(self) -> bool:
        return False

    @property
    def trusted_host_state_available(self) -> bool:
        return False

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "trust_level": self.trust_level,
            "classification_status": self.classification_status,
            "attestation_status": self.attestation_status,
            "trusted_host_observation": False,
            "hardware_observed": False,
            "host_access_performed": False,
            "hardware_access_performed": False,
            "host_access_verified": False,
            "hardware_validated": False,
            "trusted_host_attestation_available": False,
            "claimed_kernel_reported": self.claimed_kernel_reported,
            "quarantined_kernel_reported": self.claimed_kernel_reported,
            "original_claimed_provenance_classes": list(
                self.original_claimed_provenance_classes
            ),
            "unverified_claim_count": self.unverified_claim_count,
            "unverified_claims_truncated": self.unverified_claims_truncated,
            "unverified_claims": [_deep_thaw(claim) for claim in self.unverified_claims],
            "source_note": self.source_note,
            "analysis_boundary": self.analysis_boundary,
        }
        if self.input_kind is not None:
            payload["input_kind"] = self.input_kind
        if self.reason is not None:
            payload["reason"] = self.reason
        return payload

def _validate_trust_state(value: Any) -> AnalysisTrustState | None:
    if value is None:
        return None
    if type(value) is not AnalysisTrustState:
        raise TrustBoundaryError(
            "trust_state must be an AnalysisTrustState produced by the trust-aware boundary",
            code="trust.invalid_state",
            path="trust_state",
        )
    if (
        value.trusted_host_observation
        or value.hardware_observed
        or value.hardware_access_performed
        or value.host_access_performed
        or value.host_access_verified
        or value.hardware_validated
        or value.trusted_host_attestation_available
        or value.attestation_status != ATTESTATION_STATUS_UNAVAILABLE
        or value.trust_level not in {TRUST_LEVEL_EXTERNAL_CLAIM, TRUST_LEVEL_UNAVAILABLE}
    ):
        raise TrustBoundaryError(
            "trust_state is invalid or attempts to assert unavailable trusted host observation",
            code="trust.invalid_state",
            path="trust_state",
        )
    return value


def _reject_forbidden_claims(findings: tuple[ClaimFinding, ...], label: str) -> None:
    for finding in forbidden_claim_findings(findings):
        raise TrustBoundaryError(
            f"{label}: {finding.message} at {finding.path}",
            code=finding.code,
            path=finding.path,
        )


def _prepare_manifest_for_trust_aware(
    run: Any,
    *,
    path: str,
    trust_state: AnalysisTrustState | None = None,
) -> tuple[Any, AnalysisTrustState]:
    override = _validate_trust_state(trust_state)
    findings = inspect_external_claims(run, path=path)
    _reject_forbidden_claims(findings, path)
    if isinstance(run, Mapping):
        sanitized, sanitized_findings = sanitize_kernel_reported_claims(run, path=path)
        trust_findings = findings if kernel_claim_findings(findings) else sanitized_findings
        derived = AnalysisTrustState.from_findings(
            trust_findings, input_kind="trust_aware_manifest"
        )
        combined = AnalysisTrustState.combine({"provided": override, "manifest": derived})
        return sanitized, combined
    try:
        sanitized = copy.deepcopy(run)
    except Exception:
        sanitized = run
    derived = AnalysisTrustState.from_findings(
        findings, input_kind="trust_aware_manifest"
    )
    combined = AnalysisTrustState.combine({"provided": override, "manifest": derived})
    return sanitized, combined


def _trust_limitations(state: AnalysisTrustState, *, subject: str) -> tuple[str, ...]:
    limitations = [
        f"Trust-aware {subject} treats externally supplied provenance as an unverified "
        "external claim; trusted host-observation attestation is unavailable "
        f"({TRUST_NOTE})"
    ]
    if state.claimed_kernel_reported:
        limitations.append(
            "Externally supplied kernel_reported metadata was quarantined as unknown "
            "and cannot establish host observation or satisfy kernel-only requirements."
        )
    if state.trust_level == TRUST_LEVEL_UNAVAILABLE:
        limitations.append(
            "No usable trust state was available; host-observation requirements are denied."
        )
    return tuple(limitations)


def _assert_untrusted_host_flags(state: AnalysisTrustState, *, label: str) -> None:
    if state.trusted_host_observation is True:
        raise TrustBoundaryError(
            f"{label}: trusted host observation is unavailable in this milestone",
            code="trust.attestation_unavailable",
            path="trust_state",
        )


def _assert_untrusted_dataset(dataset: Any, *, label: str) -> None:
    if getattr(dataset, "hardware_observed", False) is True or getattr(
        getattr(dataset, "eligibility", None), "hardware_observed", False
    ) is True:
        raise TrustBoundaryError(
            f"{label}: untrusted dataset cannot claim hardware_observed=True",
            code="trust.host_observation_unavailable",
            path=label,
        )


def _assert_no_forbidden_host_claims(value: Any, *, label: str) -> None:
    payload = value.to_dict() if hasattr(value, "to_dict") else value
    findings = inspect_external_claims(payload, path=label)
    _reject_forbidden_claims(findings, label)

@dataclass(frozen=True, slots=True)
class TrustAwareBaselineResult:
    dataset: Any
    trust_state: AnalysisTrustState
    trust_limitations: tuple[str, ...] = ()

    @property
    def hardware_observed(self) -> bool:
        return False

    def to_dict(self) -> dict[str, Any]:
        payload = (
            self.dataset.to_dict()
            if hasattr(self.dataset, "to_dict")
            else copy.deepcopy(self.dataset)
        )
        if isinstance(payload, Mapping):
            payload = dict(payload)
            payload["hardware_observed"] = False
            payload["hardware_validated"] = False
            payload["provenance_trust"] = self.trust_state.to_dict()
            payload["trust_limitations"] = list(self.trust_limitations)
            payload["analysis_boundary"] = ANALYSIS_BOUNDARY
            payload["read_only"] = True
            payload["advisory_only"] = True
            payload["execution_performed"] = False
        return payload


@dataclass(frozen=True, slots=True)
class TrustAwareComparisonResult:
    comparison: Any
    trust_state: AnalysisTrustState
    trust_limitations: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload = (
            self.comparison.to_dict()
            if hasattr(self.comparison, "to_dict")
            else copy.deepcopy(self.comparison)
        )
        if isinstance(payload, Mapping):
            payload = dict(payload)
            payload["provenance_trust"] = self.trust_state.to_dict()
            payload["trust_limitations"] = list(self.trust_limitations)
            payload["analysis_boundary"] = ANALYSIS_BOUNDARY
        return payload


@dataclass(frozen=True, slots=True)
class TrustAwareIntelligenceResult:
    report: Any
    trust_state: AnalysisTrustState
    trust_limitations: tuple[str, ...] = ()

    @property
    def hardware_observed(self) -> bool:
        return False

    def to_dict(self) -> dict[str, Any]:
        payload = (
            self.report.to_dict()
            if hasattr(self.report, "to_dict")
            else copy.deepcopy(self.report)
        )
        if isinstance(payload, Mapping):
            payload = dict(payload)
            payload["hardware_observed"] = False
            payload["hardware_validated"] = False
            payload["provenance_trust"] = self.trust_state.to_dict()
            payload["trust_limitations"] = list(self.trust_limitations)
            payload["analysis_boundary"] = ANALYSIS_BOUNDARY
        return payload


@dataclass(frozen=True, slots=True)
class TrustAwarePolicyResult:
    report: Any
    trust_state: AnalysisTrustState
    trust_limitations: tuple[str, ...] = ()
    trust_gate_enforced: bool = True
    requested_require_kernel_reported_for_safety: bool = True
    effective_require_kernel_reported_for_safety: bool = True

    @property
    def decision(self) -> Any:
        return getattr(self.report, "decision", None)

    @property
    def known_limitations(self) -> tuple[str, ...]:
        return tuple(getattr(self.report, "known_limitations", ()) or ())

    @property
    def execution_performed(self) -> bool:
        return False

    def to_dict(self) -> dict[str, Any]:
        payload = (
            self.report.to_dict()
            if hasattr(self.report, "to_dict")
            else copy.deepcopy(self.report)
        )
        if isinstance(payload, Mapping):
            payload = dict(payload)
            payload["hardware_observed"] = False
            payload["hardware_validated"] = False
            payload["execution_performed"] = False
            payload["provenance_trust"] = self.trust_state.to_dict()
            payload["trust_limitations"] = list(self.trust_limitations)
            payload["trust_gate_enforced"] = self.trust_gate_enforced
            payload["requested_require_kernel_reported_for_safety"] = (
                self.requested_require_kernel_reported_for_safety
            )
            payload["effective_require_kernel_reported_for_safety"] = (
                self.effective_require_kernel_reported_for_safety
            )
            payload["analysis_boundary"] = ANALYSIS_BOUNDARY
        return payload

def build_trust_aware_baseline_dataset(
    runs: Any,
    *,
    requirements: BaselineRequirements | None = None,
    baseline_id: Any = None,
    created_at: Any = None,
    justifications: Mapping | None = None,
    trust_states: Sequence[AnalysisTrustState] | None = None,
) -> TrustAwareBaselineResult:
    """Build a baseline only through the trust-aware boundary."""
    if trust_states is not None:
        if isinstance(trust_states, (str, bytes, Mapping)) or not isinstance(
            trust_states, Sequence
        ):
            raise TrustBoundaryError(
                "trust_states must be a sequence of AnalysisTrustState values",
                code="trust.invalid_state",
                path="trust_states",
            )
        trust_states = tuple(trust_states)
    if isinstance(runs, (list, tuple)):
        if trust_states is not None and len(trust_states) != len(runs):
            raise TrustBoundaryError(
                "trust_states must match the supplied baseline runs",
                code="trust.invalid_state",
                path="trust_states",
            )
        sanitized_runs = []
        states: list[AnalysisTrustState] = []
        for index, run in enumerate(runs):
            override = trust_states[index] if trust_states is not None else None
            sanitized, state = _prepare_manifest_for_trust_aware(
                run,
                path=f"runs[{index}]",
                trust_state=override,
            )
            sanitized_runs.append(sanitized)
            states.append(state)
        aggregate = (
            AnalysisTrustState.combine(
                {f"runs[{index}]": state for index, state in enumerate(states)}
            )
            if states
            else AnalysisTrustState.unavailable("no baseline runs were supplied")
        )
        dataset = build_baseline_dataset(
            sanitized_runs,
            requirements=requirements,
            baseline_id=baseline_id,
            created_at=created_at,
            justifications=justifications,
        )
    else:
        override = trust_states[0] if trust_states else None
        sanitized, aggregate = _prepare_manifest_for_trust_aware(
            runs,
            path="runs",
            trust_state=override,
        )
        dataset = build_baseline_dataset(
            sanitized,
            requirements=requirements,
            baseline_id=baseline_id,
            created_at=created_at,
            justifications=justifications,
        )
    _assert_untrusted_host_flags(aggregate, label="baseline")
    _assert_untrusted_dataset(dataset, label="baseline")
    return TrustAwareBaselineResult(
        dataset=dataset,
        trust_state=aggregate,
        trust_limitations=_trust_limitations(aggregate, subject="baseline evaluation"),
    )


def compare_trust_aware_run_to_baseline(
    run: Any,
    baseline: Any,
    *,
    requirements: BaselineRequirements | None = None,
    justifications: Mapping | None = None,
    trust_state: AnalysisTrustState | None = None,
) -> TrustAwareComparisonResult:
    """Compare a run to a trust-aware baseline; legacy datasets are rejected."""
    if type(baseline) is not TrustAwareBaselineResult:
        raise TrustBoundaryError(
            "baseline must be a TrustAwareBaselineResult; legacy BaselineDataset "
            "is not accepted by trust-aware comparison",
            code="trust.invalid_baseline",
            path="baseline",
        )
    baseline_state = _validate_trust_state(baseline.trust_state)
    if baseline_state is None:
        raise TrustBoundaryError(
            "baseline trust state is unavailable",
            code="trust.invalid_state",
            path="baseline",
        )
    _assert_untrusted_host_flags(baseline_state, label="baseline")
    _assert_untrusted_dataset(baseline.dataset, label="baseline")
    sanitized_run, run_state = _prepare_manifest_for_trust_aware(
        run,
        path="candidate",
        trust_state=trust_state,
    )
    aggregate = AnalysisTrustState.combine(
        {"run": run_state, "baseline": baseline_state}
    )
    comparison = compare_run_to_baseline(
        sanitized_run,
        baseline.dataset,
        requirements=requirements,
        justifications=justifications,
    )
    return TrustAwareComparisonResult(
        comparison=comparison,
        trust_state=aggregate,
        trust_limitations=_trust_limitations(aggregate, subject="baseline comparison"),
    )

def analyze_trust_aware_battery_run(
    run: Any,
    *,
    baseline: Any = None,
    comparison: Any = None,
    requirements: BaselineRequirements | None = None,
    thresholds: IntelligenceThresholds | None = None,
    trust_state: AnalysisTrustState | None = None,
) -> TrustAwareIntelligenceResult:
    """Analyze one run through trust-aware baseline/intelligence wrappers."""
    if baseline is not None and type(baseline) is not TrustAwareBaselineResult:
        raise TrustBoundaryError(
            "baseline must be a TrustAwareBaselineResult for trust-aware intelligence",
            code="trust.invalid_baseline",
            path="baseline",
        )
    if comparison is not None and type(comparison) is not TrustAwareComparisonResult:
        raise TrustBoundaryError(
            "comparison must be a TrustAwareComparisonResult for trust-aware intelligence",
            code="trust.invalid_comparison",
            path="comparison",
        )
    sanitized_run, run_state = _prepare_manifest_for_trust_aware(
        run,
        path="candidate",
        trust_state=trust_state,
    )
    parts: dict[str, AnalysisTrustState | None] = {"run": run_state}
    baseline_obj = None
    comparison_obj = None
    if baseline is not None:
        baseline_state = _validate_trust_state(baseline.trust_state)
        if baseline_state is None:
            raise TrustBoundaryError(
                "baseline trust state is unavailable",
                code="trust.invalid_state",
                path="baseline",
            )
        _assert_untrusted_host_flags(baseline_state, label="baseline")
        _assert_untrusted_dataset(baseline.dataset, label="baseline")
        parts["baseline"] = baseline_state
        baseline_obj = baseline.dataset
    if comparison is not None:
        comparison_state = _validate_trust_state(comparison.trust_state)
        if comparison_state is None:
            raise TrustBoundaryError(
                "comparison trust state is unavailable",
                code="trust.invalid_state",
                path="comparison",
            )
        _assert_untrusted_host_flags(comparison_state, label="comparison")
        _assert_no_forbidden_host_claims(comparison.comparison, label="comparison")
        parts["comparison"] = comparison_state
        comparison_obj = comparison.comparison
    aggregate = AnalysisTrustState.combine(parts)
    report = analyze_battery_run(
        sanitized_run,
        baseline=baseline_obj,
        comparison=comparison_obj,
        requirements=requirements,
        thresholds=thresholds,
    )
    if (
        getattr(report, "hardware_observed", False) is True
        or getattr(report, "measurement_class", None) == "kernel_reported"
        or getattr(report, "evidence_quality", None) in _TRUSTED_EVIDENCE_QUALITY
    ):
        raise TrustBoundaryError(
            "untrusted intelligence result cannot claim kernel-reported or host-observed evidence",
            code="trust.host_observation_unavailable",
            path="intelligence",
        )
    return TrustAwareIntelligenceResult(
        report=report,
        trust_state=aggregate,
        trust_limitations=_trust_limitations(aggregate, subject="intelligence analysis"),
    )

def evaluate_trust_aware_policy(
    intelligence: Any,
    *,
    preferences: UserPreferences | None = None,
    constraints: OperatingConstraints | None = None,
    thresholds: PolicyThresholds | None = None,
    previous_state: PolicyState | None = None,
) -> TrustAwarePolicyResult:
    """Evaluate policy only from a trust-aware intelligence result."""
    if type(intelligence) is not TrustAwareIntelligenceResult:
        raise TrustBoundaryError(
            "policy evaluation requires a TrustAwareIntelligenceResult; legacy "
            "BatteryIntelligenceReport lacks a trust state",
            code="trust.invalid_intelligence",
            path="intelligence",
        )
    state = _validate_trust_state(intelligence.trust_state)
    if state is None:
        raise TrustBoundaryError(
            "intelligence trust state is unavailable",
            code="trust.invalid_state",
            path="intelligence",
        )
    _assert_untrusted_host_flags(state, label="intelligence")
    report = intelligence.report
    if (
        getattr(report, "hardware_observed", False) is True
        or getattr(report, "measurement_class", None) == "kernel_reported"
        or getattr(report, "evidence_quality", None) in _TRUSTED_EVIDENCE_QUALITY
    ):
        raise TrustBoundaryError(
            "untrusted intelligence result cannot be used as kernel/host-observed policy evidence",
            code="trust.host_observation_unavailable",
            path="intelligence",
        )
    if constraints is not None and not isinstance(constraints, OperatingConstraints):
        raise ValueError("constraints must be an OperatingConstraints instance")
    base_constraints = constraints if constraints is not None else OperatingConstraints()
    requested_safety = base_constraints.require_kernel_reported_for_safety
    effective_constraints = (
        base_constraints
        if requested_safety is True
        else replace(base_constraints, require_kernel_reported_for_safety=True)
    )
    policy_report = evaluate_policy(
        report,
        preferences=preferences,
        constraints=effective_constraints,
        thresholds=thresholds,
        previous_state=previous_state,
    )
    if (
        getattr(policy_report, "hardware_observed", False) is True
        or getattr(policy_report, "measurement_class", None) == "kernel_reported"
    ):
        raise TrustBoundaryError(
            "untrusted policy result cannot claim kernel-reported or host-observed evidence",
            code="trust.host_observation_unavailable",
            path="policy",
        )
    limitations = list(_trust_limitations(state, subject="policy evaluation"))
    limitations.append(
        "Kernel-only policy safety evidence requires trusted host observation; "
        "trusted host attestation is unavailable, so unverified, fixture, synthetic, "
        "or replay evidence cannot satisfy kernel-only safety gates."
    )
    if requested_safety is not True:
        limitations.append(
            "Trust-aware policy evaluation enforced require_kernel_reported_for_safety=True "
            "because the supplied OperatingConstraints disabled it."
        )
    return TrustAwarePolicyResult(
        report=policy_report,
        trust_state=state,
        trust_limitations=tuple(limitations),
        trust_gate_enforced=True,
        requested_require_kernel_reported_for_safety=requested_safety,
        effective_require_kernel_reported_for_safety=True,
    )
