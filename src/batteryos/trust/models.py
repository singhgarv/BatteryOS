"""V0.3 trust-chain models for software provenance and authorization integrity."""

from collections.abc import Mapping
from dataclasses import dataclass, field
import copy
from typing import Any

from batteryos.immutability import freeze_value
from batteryos.telemetry.linux_validation.model import TelemetryIssue

TRUST_SCHEMA_VERSION = 1
TRUST_KIND = "batteryos_trust_verification_result"
SIGNATURE_ENVELOPE_KIND = "batteryos_signature_envelope"
SIGNATURE_ALGORITHM_HMAC_SHA256 = "hmac-sha256"
SIGNATURE_ALGORITHMS = (SIGNATURE_ALGORITHM_HMAC_SHA256,)
SIGNATURE_SCOPE_SOFTWARE_ARTIFACT = "batteryos_software_artifact_authentication"
SIGNATURE_SCOPE_TRUSTED_TIME = "batteryos_trusted_time_evidence"
SIGNATURE_SCOPE_HOST_AUTHORIZATION = "batteryos_host_authorization"
KEY_STATUS_ACTIVE = "active"
KEY_STATUS_REVOKED = "revoked"
KEY_STATUS_DISABLED = "disabled"
KEY_STATUS_COMPROMISED = "compromised"
KEY_STATUS_RETIRED = "retired"
KEY_STATUS_EXPIRED = "expired"
KEY_STATUSES = (
    KEY_STATUS_ACTIVE,
    KEY_STATUS_REVOKED,
    KEY_STATUS_DISABLED,
    KEY_STATUS_COMPROMISED,
    KEY_STATUS_RETIRED,
    KEY_STATUS_EXPIRED,
)
TRUSTED_TIME_SOURCE_SYNTHETIC_TEST = "synthetic_test_clock"
TRUSTED_TIME_SOURCE_CONFIGURED = "configured_trusted_clock"
TRUSTED_TIME_SOURCE_KINDS = (
    TRUSTED_TIME_SOURCE_SYNTHETIC_TEST,
    TRUSTED_TIME_SOURCE_CONFIGURED,
)
HOST_ACCESS_AUTHORIZATION_KIND = "batteryos_host_access_authorization"
HOST_ACCESS_STATUS_APPROVED = "approved"
HOST_ACCESS_STATUSES = (
    HOST_ACCESS_STATUS_APPROVED,
    "pending",
    "denied",
    "expired",
    "revoked",
)
HOST_AUTHORIZATION_LIMITATION = (
    "Software trust-chain verification authenticates canonical offline artifacts "
    "against an independently configured synthetic trust anchor. It does not "
    "establish hardware authenticity, production key custody, a trusted wall "
    "clock, OS privilege or permission to access a real host."
)

TRUST_REASON_CONFIGURATION_MISSING = "v03.trust.configuration_missing"
TRUST_REASON_CONFIGURATION_INVALID = "v03.trust.configuration_invalid"
TRUST_REASON_KEY_UNKNOWN = "v03.provenance.key_unknown"
TRUST_REASON_KEY_UNTRUSTED = "v03.provenance.key_untrusted"
TRUST_REASON_KEY_REVOKED = "v03.provenance.key_revoked"
TRUST_REASON_KEY_EXPIRED = "v03.provenance.key_expired"
TRUST_REASON_KEY_NOT_YET_VALID = "v03.provenance.key_not_yet_valid"
TRUST_REASON_IDENTITY_MISMATCH = "v03.provenance.identity_mismatch"
TRUST_REASON_SIGNATURE_MALFORMED = "v03.provenance.signature_malformed"
TRUST_REASON_SIGNATURE_INVALID = "v03.provenance.signature_invalid"
TRUST_REASON_ARTIFACT_MODIFIED = "v03.provenance.artifact_modified"
TRUST_REASON_ALGORITHM_UNSUPPORTED = "v03.provenance.algorithm_unsupported"
TRUST_REASON_TIME_MISSING = "v03.provenance.time_missing"
TRUST_REASON_TIME_INCONSISTENT = "v03.provenance.time_inconsistent"
TRUST_REASON_PROVENANCE_MISSING = "v03.provenance.missing"
TRUST_REASON_PROVENANCE_DUPLICATE = "v03.provenance.duplicate"
TRUST_REASON_TRUSTED_TIME_MISSING = "v03.trusted_time.missing"
TRUST_REASON_TRUSTED_TIME_INVALID = "v03.trusted_time.invalid"
TRUST_REASON_TRUSTED_TIME_SOURCE_INVALID = "v03.trusted_time.source_invalid"
TRUST_REASON_TRUSTED_TIME_MISMATCH = "v03.authorization.time_inconsistent"
TRUST_REASON_HOST_AUTH_MISSING = "v03.host_authorization.missing"
TRUST_REASON_HOST_AUTH_BOOLEAN_NOT_SUFFICIENT = (
    "v03.host_authorization.boolean_not_sufficient"
)
TRUST_REASON_HOST_AUTH_SCOPE_MISMATCH = "v03.host_authorization.scope_mismatch"
TRUST_REASON_HOST_AUTH_APPROVAL_MISMATCH = "v03.host_authorization.approval_mismatch"
TRUST_REASON_HOST_AUTH_REVOKED = "v03.host_authorization.revoked"
TRUST_REASON_HOST_AUTH_EXPIRED = "v03.host_authorization.expired"
TRUST_REASON_HOST_AUTH_NOT_YET_VALID = "v03.host_authorization.not_yet_valid"
TRUST_REASON_HOST_AUTH_TIME_INVALID = "v03.host_authorization.time_invalid"
TRUST_REASON_HOST_AUTH_TIME_SOURCE_MISMATCH = "v03.host_authorization.time_source_mismatch"
TRUST_REASON_AUTH_REQUEST_REUSE = "v03.authorization.request_reuse"
TRUST_REASON_AUTH_UPSTREAM_MISMATCH = "v03.authorization.upstream_mismatch"
TRUST_REASON_AUTH_EXPIRED = "v03.authorization.expired"
TRUST_REASON_AUTH_REVOKED = "v03.authorization.revoked"
TRUST_REASON_AUTH_TIME_MISSING = "v03.authorization.time_missing"
TRUST_REASON_AUTH_TIME_INCONSISTENT = "v03.authorization.time_inconsistent"
TRUST_REASON_READINESS_ARTIFACTS_MISSING = "v03.readiness.artifacts_missing"
TRUST_REASON_READINESS_NOT_READY = "v03.readiness.recomputed_not_ready"
TRUST_REASON_READINESS_RECOMPUTED_MISMATCH = "v03.readiness.recomputed_mismatch"
TRUST_REASON_READINESS_DIGEST_MISMATCH = "v03.readiness.digest_mismatch"
TRUST_REASON_READINESS_IDENTIFIER_MISMATCH = "v03.readiness.identifier_mismatch"
TRUST_REASON_READINESS_REPORT_MISMATCH = "v03.readiness.report_mismatch"
TRUST_REASON_READINESS_EVIDENCE_MISMATCH = "v03.readiness.evidence_mismatch"
TRUST_REASON_READINESS_TRACEABILITY_MISMATCH = "v03.readiness.traceability_mismatch"
TRUST_REASON_READINESS_SAFETY_FLAG_MISMATCH = "v03.readiness.safety_flag_mismatch"
TRUST_REASON_READINESS_RECOMPUTED_INVALID = "v03.readiness.recomputed_invalid"
TRUST_REASON_KEY_COMPROMISED = "v05.lifecycle.key_compromised"
TRUST_REASON_LIFECYCLE_TRANSITION_INVALID = "v05.lifecycle.transition_invalid"
TRUST_REASON_LIFECYCLE_STATE_INVALID = "v05.lifecycle.state_invalid"
TRUST_REASON_STORE_INTEGRITY_FAILED = "v05.trust_store.integrity_failed"
TRUST_REASON_STORE_IDENTITY_MISMATCH = "v05.trust_store.identity_mismatch"
TRUST_REASON_STORE_ROLLBACK = "v05.trust_store.rollback"
TRUST_REASON_STORE_VERSION_REGRESSION = "v05.trust_store.version_regression"
TRUST_REASON_STORE_VERSION_NOT_ADVANCED = "v05.trust_store.version_not_advanced"
TRUST_REASON_STORE_CONFIGURATION_MODIFIED = "v05.trust_store.configuration_modified"
TRUST_REASON_STORE_CHAIN_MISMATCH = "v05.trust_store.chain_mismatch"
TRUST_REASON_PROVIDER_MISSING = "v05.provider.missing"
TRUST_REASON_PROVIDER_UNAVAILABLE = "v05.provider.unavailable"
TRUST_REASON_PROVIDER_MISMATCH = "v05.provider.mismatch"
TRUST_REASON_ALGORITHM_POLICY_VIOLATION = "v05.provider.algorithm_policy_violation"
TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE = "v05.production.trust_unavailable"
TRUST_REASON_PRODUCTION_ALGORITHM_FORBIDDEN = "v05.production.algorithm_forbidden"
TRUST_REASON_CONFIGURATION_MISSING = "v05.configuration.missing"
TRUST_REASON_CONFIGURATION_INVALID = "v05.configuration.invalid"
TRUST_REASON_CONFIGURATION_MODE_INVALID = "v05.configuration.mode_invalid"
TRUST_REASON_CONFIGURATION_BYPASS_FORBIDDEN = "v05.configuration.bypass_forbidden"
TRUST_REASON_PRODUCTION_OPERATIONS_FORBIDDEN = "v05.production.operations_forbidden"
TRUST_REASON_TIME_AUTHORITY_UNKNOWN = "v05.trusted_time.authority_unknown"
TRUST_REASON_TIME_AUTHORITY_UNTRUSTED = "v05.trusted_time.authority_untrusted"
TRUST_REASON_TIME_AUTHORITY_REVOKED = "v05.trusted_time.authority_revoked"
TRUST_REASON_TIME_AUTHORITY_COMPROMISED = "v05.trusted_time.authority_compromised"
TRUST_REASON_TIME_AUTHORITY_EXPIRED = "v05.trusted_time.authority_expired"
TRUST_REASON_TIME_AUTHORITY_NOT_YET_VALID = "v05.trusted_time.authority_not_yet_valid"
TRUST_REASON_TIME_AUTHORITY_UNAVAILABLE = "v05.trusted_time.authority_unavailable"
TRUST_REASON_TIME_AUTHORITY_ROLLBACK = "v05.trusted_time.authority_rollback"
TRUST_REASON_TIME_ASSERTION_MISSING = "v05.trusted_time.assertion_missing"
TRUST_REASON_TIME_ASSERTION_INVALID = "v05.trusted_time.assertion_invalid"
TRUST_REASON_TIME_ASSERTION_EXPIRED = "v05.trusted_time.assertion_expired"
TRUST_REASON_TIME_ASSERTION_NOT_YET_VALID = "v05.trusted_time.assertion_not_yet_valid"
TRUST_REASON_TIME_REPLAYED = "v05.trusted_time.replayed"
TRUST_REASON_TIME_SEQUENCE_REPLAY = "v05.trusted_time.sequence_replay"
TRUST_REASON_TIME_CLOCK_ROLLBACK = "v05.trusted_time.clock_rollback"
TRUST_REASON_TIME_CLOCK_DRIFT = "v05.trusted_time.clock_drift"
TRUST_REASON_TIME_SUBJECT_MISMATCH = "v05.trusted_time.subject_mismatch"
TRUST_REASON_TIME_PRODUCTION_UNAVAILABLE = "v05.trusted_time.production_unavailable"
TRUST_REASON_TIME_FRESHNESS_MISSING = "v05.trusted_time.freshness_missing"
TRUST_REASON_TIME_VERIFICATION_INVALID = "v05.trusted_time.verification_invalid"
TRUST_REASON_STORE_UPDATE_UNSIGNED = "v06.store_update.unsigned"
TRUST_REASON_STORE_UPDATE_SIGNATURE_INVALID = "v06.store_update.signature_invalid"
TRUST_REASON_STORE_UPDATE_POLICY_MISMATCH = "v06.store_update.policy_mismatch"
TRUST_REASON_STORE_UPDATE_REPLAYED = "v06.store_update.replayed"
TRUST_REASON_STORE_UPDATE_FORKED = "v06.store_update.forked"
TRUST_REASON_STORE_UPDATE_BOOTSTRAP_REQUIRED = "v06.store_update.bootstrap_required"
TRUST_REASON_STORE_UPDATE_SELF_SIGNED = "v06.store_update.self_signed"
TRUST_REASON_STORE_UPDATE_KEY_VERSION_MISMATCH = "v06.store_update.key_version_mismatch"
TRUST_REASON_STORE_UPDATE_DIGEST_MISMATCH = "v06.store_update.digest_mismatch"
TRUST_REASON_STORE_UPDATE_SCHEMA_UNSUPPORTED = "v06.store_update.schema_unsupported"
TRUST_REASON_REPLAY_STATE_INVALID = "v06.replay_state.invalid"
TRUST_REASON_REPLAY_STATE_CORRUPTED = "v06.replay_state.corrupted"
TRUST_REASON_REPLAY_STATE_VERSION_CONFLICT = "v06.replay_state.version_conflict"
TRUST_REASON_REPLAY_STATE_NONCE_REPLAYED = "v06.replay_state.nonce_replayed"
TRUST_REASON_REPLAY_STATE_EVENT_REPLAYED = "v06.replay_state.event_replayed"
TRUST_REASON_REPLAY_STATE_SEQUENCE_REPLAYED = "v06.replay_state.sequence_replayed"
TRUST_REASON_REPLAY_STATE_WATERMARK_ROLLBACK = "v06.replay_state.watermark_rollback"
TRUST_REASON_REPLAY_STATE_MIGRATION_UNSUPPORTED = "v06.replay_state.migration_unsupported"
TRUST_REASON_REPLAY_STATE_COMMIT_CONFLICT = "v06.replay_state.commit_conflict"
TRUST_REASON_AUDIT_EVENT_INVALID = "v06.audit_chain.event_invalid"
TRUST_REASON_AUDIT_EVENT_MISSING = "v06.audit_chain.missing_event"
TRUST_REASON_AUDIT_EVENT_REORDERED = "v06.audit_chain.reordered"
TRUST_REASON_AUDIT_EVENT_MODIFIED = "v06.audit_chain.modified"
TRUST_REASON_AUDIT_CHAIN_TRUNCATED = "v06.audit_chain.truncated"
TRUST_REASON_AUDIT_CHECKPOINT_INVALID = "v06.audit_chain.checkpoint_invalid"
TRUST_REASON_AUDIT_CHECKPOINT_MISMATCH = "v06.audit_chain.checkpoint_mismatch"
TRUST_REASON_AUDIT_AUTH_INVALID = "v06.audit_chain.auth_invalid"
TRUST_REASON_AUDIT_STORE_VERSION_MISSING = "v06.audit_chain.store_version_missing"
TRUST_REASON_PRODUCTION_CUSTODY_UNAVAILABLE = "v06.production.custody_unavailable"
TRUST_REASON_PRODUCTION_PROVIDER_UNAVAILABLE = "v06.production.provider_unavailable"
TRUST_REASON_PRODUCTION_POLICY_UNAVAILABLE = "v06.production.policy_unavailable"

TRUST_REASON_CODES = frozenset(
    value
    for name, value in tuple(globals().items())
    if name.startswith("TRUST_REASON_") and name != "TRUST_REASON_CODES"
)


def _copy(value: Any) -> Any:
    try:
        return copy.deepcopy(value)
    except Exception:
        return value


def _freeze_metadata(value: Any) -> Any:
    try:
        if isinstance(value, Mapping):
            return freeze_value(value)
        return freeze_value(value) if isinstance(value, list) else value
    except RecursionError:
        return value


@dataclass(frozen=True)
class TrustedKey:
    """An independently configured software verification key.

    Key material is excluded from repr and serialization. V0.3 provides only
    synthetic HMAC-SHA-256 verification; production key custody and public-key
    trust anchors remain unavailable.
    """

    key_id: str
    signer_identity: str
    secret: bytes = field(repr=False)
    algorithm: str = SIGNATURE_ALGORITHM_HMAC_SHA256
    status: str = KEY_STATUS_ACTIVE
    valid_from: str | None = None
    expires_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    key_version: int = 1
    rotated_from_key_id: str | None = None
    replaced_by_key_id: str | None = None
    revoked_at: str | None = None
    compromised_at: str | None = None
    compromise_reason: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_public_dict(self) -> dict[str, Any]:
        return {
            "key_id": self.key_id,
            "signer_identity": self.signer_identity,
            "algorithm": self.algorithm,
            "status": self.status,
            "valid_from": self.valid_from,
            "expires_at": self.expires_at,
            "metadata": _copy(self.metadata),
            "key_version": self.key_version,
            "rotated_from_key_id": self.rotated_from_key_id,
            "replaced_by_key_id": self.replaced_by_key_id,
            "revoked_at": self.revoked_at,
            "compromised_at": self.compromised_at,
            "compromise_reason": self.compromise_reason,
        }


@dataclass(frozen=True)
class SignatureEnvelope:
    """Canonical artifact signature envelope; never contains trusted key material."""

    key_id: str
    signer_identity: str
    artifact_kind: str
    artifact_id: str
    artifact_digest: str
    issued_at: str
    signature: str = ""
    algorithm: str = SIGNATURE_ALGORITHM_HMAC_SHA256
    scope: str = SIGNATURE_SCOPE_SOFTWARE_ARTIFACT
    expires_at: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = SIGNATURE_ENVELOPE_KIND
    schema_version: int = TRUST_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def signing_payload_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "key_id": self.key_id,
            "signer_identity": self.signer_identity,
            "algorithm": self.algorithm,
            "artifact_kind": self.artifact_kind,
            "artifact_id": self.artifact_id,
            "artifact_digest": self.artifact_digest,
            "issued_at": self.issued_at,
            "expires_at": self.expires_at,
            "scope": self.scope,
            "metadata": _copy(self.metadata),
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.signing_payload_dict()
        payload["signature"] = self.signature
        return payload


@dataclass(frozen=True)
class TrustedTimeRecord:
    """Signed deterministic time evidence; no real trusted clock is implemented."""

    source_id: str
    timestamp: str
    source_kind: str = TRUSTED_TIME_SOURCE_SYNTHETIC_TEST
    provenance: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = "batteryos_trusted_time_record"
    schema_version: int = TRUST_SCHEMA_VERSION

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def time_claim_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "source_id": self.source_id,
            "source_kind": self.source_kind,
            "timestamp": self.timestamp,
            "metadata": _copy(self.metadata),
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.time_claim_dict()
        payload["provenance"] = (
            self.provenance.to_dict()
            if hasattr(self.provenance, "to_dict")
            else _copy(self.provenance)
        )
        return payload


@dataclass(frozen=True)
class HostAccessAuthorization:
    """Offline host-access authorization contract; never live host permission."""

    authorization_id: str
    request_id: str
    operation: str
    scope: str
    policy_id: str
    policy_version: int
    approval_id: str
    evidence_bundle_id: str
    evidence_digest: str
    readiness_assessment_id: str
    readiness_assessment_digest: str
    issued_at: str
    valid_from: str
    expires_at: str
    status: str = HOST_ACCESS_STATUS_APPROVED
    time_source: str = "unavailable"
    revoked: bool = False
    revoked_at: str | None = None
    revocation_reason: str | None = None
    authorization_digest: str = ""
    provenance: Any = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = HOST_ACCESS_AUTHORIZATION_KIND
    schema_version: int = TRUST_SCHEMA_VERSION
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def authorization_payload_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "authorization_id": self.authorization_id,
            "request_id": self.request_id,
            "operation": self.operation,
            "scope": self.scope,
            "policy_id": self.policy_id,
            "policy_version": self.policy_version,
            "approval_id": self.approval_id,
            "evidence_bundle_id": self.evidence_bundle_id,
            "evidence_digest": self.evidence_digest,
            "readiness_assessment_id": self.readiness_assessment_id,
            "readiness_assessment_digest": self.readiness_assessment_digest,
            "issued_at": self.issued_at,
            "valid_from": self.valid_from,
            "expires_at": self.expires_at,
            "status": self.status,
            "time_source": self.time_source,
            "revoked": self.revoked,
            "revoked_at": self.revoked_at,
            "revocation_reason": self.revocation_reason,
            "metadata": _copy(self.metadata),
        }

    def to_dict(self) -> dict[str, Any]:
        payload = self.authorization_payload_dict()
        payload["authorization_digest"] = self.authorization_digest
        payload["provenance"] = (
            self.provenance.to_dict()
            if hasattr(self.provenance, "to_dict")
            else _copy(self.provenance)
        )
        payload.update(
            {
                "simulated": self.simulated,
                "offline_only": self.offline_only,
                "read_only": self.read_only,
                "advisory_only": self.advisory_only,
                "execution_performed": self.execution_performed,
                "host_access_performed": self.host_access_performed,
                "hardware_observed": self.hardware_observed,
                "hardware_validated": self.hardware_validated,
                "trusted_host_observation": self.trusted_host_observation,
                "grants_hardware_access": self.grants_hardware_access,
                "real_execution_available": self.real_execution_available,
            }
        )
        return payload


@dataclass(frozen=True)
class TrustVerificationResult:
    """Deterministic software verification result; never grants OS authority."""

    valid: bool
    integrity_verified: bool = False
    signature_verified: bool = False
    authenticity_verified: bool = False
    authorization_granted: bool = False
    reason_codes: tuple[str, ...] = ()
    issues: tuple[TelemetryIssue, ...] = ()
    key_id: str | None = None
    signer_identity: str | None = None
    artifact_kind: str | None = None
    artifact_id: str | None = None
    artifact_digest: str | None = None
    trusted_time_source: str | None = None
    metadata: dict[str, Any] = field(default_factory=dict)
    kind: str = TRUST_KIND
    schema_version: int = TRUST_SCHEMA_VERSION
    simulated: bool = field(default=True, init=False)
    offline_only: bool = field(default=True, init=False)
    read_only: bool = field(default=True, init=False)
    advisory_only: bool = field(default=True, init=False)
    execution_performed: bool = field(default=False, init=False)
    host_access_performed: bool = field(default=False, init=False)
    hardware_observed: bool = field(default=False, init=False)
    hardware_validated: bool = field(default=False, init=False)
    trusted_host_observation: bool = field(default=False, init=False)
    hardware_attestation_available: bool = field(default=False, init=False)
    grants_hardware_access: bool = field(default=False, init=False)
    real_execution_available: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "reason_codes", tuple(self.reason_codes))
        object.__setattr__(self, "issues", tuple(self.issues))
        object.__setattr__(self, "metadata", _freeze_metadata(self.metadata))

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "schema_version": self.schema_version,
            "valid": self.valid,
            "integrity_verified": self.integrity_verified,
            "signature_verified": self.signature_verified,
            "authenticity_verified": self.authenticity_verified,
            "authorization_granted": self.authorization_granted,
            "reason_codes": list(self.reason_codes),
            "issues": [issue.to_dict() for issue in self.issues],
            "key_id": self.key_id,
            "signer_identity": self.signer_identity,
            "artifact_kind": self.artifact_kind,
            "artifact_id": self.artifact_id,
            "artifact_digest": self.artifact_digest,
            "trusted_time_source": self.trusted_time_source,
            "metadata": _copy(self.metadata),
            "simulated": self.simulated,
            "offline_only": self.offline_only,
            "read_only": self.read_only,
            "advisory_only": self.advisory_only,
            "execution_performed": self.execution_performed,
            "host_access_performed": self.host_access_performed,
            "hardware_observed": self.hardware_observed,
            "hardware_validated": self.hardware_validated,
            "trusted_host_observation": self.trusted_host_observation,
            "hardware_attestation_available": self.hardware_attestation_available,
            "grants_hardware_access": self.grants_hardware_access,
            "real_execution_available": self.real_execution_available,
        }
