"""V0.6 production fail-closed and offline hygiene regression tests."""

from pathlib import Path
import unittest

from batteryos.deployment_policy import (
    DEPLOYMENT_MODE_PRODUCTION,
    evaluate_deployment_configuration,
)
from batteryos.execution import (
    OUTCOME_EXPIRED,
    OUTCOME_SIMULATED_TIMEOUT,
    SCENARIO_TIMEOUT,
    STATE_EXPIRED,
    STATE_TIMED_OUT,
    DisabledRealExecutionBackend,
    evaluate_controlled_execution,
    validate_execution_report,
)
from batteryos.provenance_trust import build_external_trust_summary
from batteryos.reporting import provenance_trust as reporting_provenance_trust
from batteryos.telemetry.linux_acquisition.config import (
    AcquisitionPolicy,
    Phase4HostAccessPolicy,
)
from batteryos.trust import (
    ALGORITHM_ECDSA_P256_SHA256,
    ALGORITHM_ED25519,
    PRODUCTION_ALGORITHM_OPTIONS,
    TRUST_REASON_PRODUCTION_CUSTODY_UNAVAILABLE,
    TRUST_REASON_PRODUCTION_POLICY_UNAVAILABLE,
    TRUST_REASON_PRODUCTION_PROVIDER_UNAVAILABLE,
    TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE,
    assess_production_provider_readiness,
)
from tests.test_execution import build_execution_case

ROOT = Path(__file__).resolve().parents[1]


class ProductionAndHygieneTests(unittest.TestCase):
    def test_production_provider_and_deployment_remain_fail_closed(self) -> None:
        ed25519 = assess_production_provider_readiness(algorithm=ALGORITHM_ED25519)
        self.assertFalse(ed25519.provider_available)
        self.assertFalse(ed25519.custody_available)
        self.assertFalse(ed25519.dependency_approved)
        self.assertFalse(ed25519.production_signing_available)
        self.assertIn(
            TRUST_REASON_PRODUCTION_PROVIDER_UNAVAILABLE,
            ed25519.reason_codes,
        )
        self.assertIn(
            TRUST_REASON_PRODUCTION_CUSTODY_UNAVAILABLE,
            ed25519.reason_codes,
        )
        self.assertFalse(ed25519.metadata["production_activation_allowed"])

        ecdsa = assess_production_provider_readiness(
            algorithm=ALGORITHM_ECDSA_P256_SHA256
        )
        self.assertFalse(ecdsa.production_signing_available)
        self.assertIn(ALGORITHM_ED25519, PRODUCTION_ALGORITHM_OPTIONS)
        self.assertIn(ALGORITHM_ECDSA_P256_SHA256, PRODUCTION_ALGORITHM_OPTIONS)

        unsupported = assess_production_provider_readiness(algorithm="hmac-sha256")
        self.assertIn(
            TRUST_REASON_PRODUCTION_POLICY_UNAVAILABLE,
            unsupported.reason_codes,
        )
        self.assertFalse(unsupported.production_signing_available)

        deployment = evaluate_deployment_configuration(
            {"mode": DEPLOYMENT_MODE_PRODUCTION}
        )
        self.assertFalse(deployment.valid)
        self.assertTrue(deployment.fail_closed)
        self.assertFalse(deployment.operational)
        self.assertIn(
            TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE,
            deployment.reason_codes,
        )

    def test_l2_timeout_has_distinct_terminal_state_from_expiry(self) -> None:
        timeout_report = evaluate_controlled_execution(
            build_execution_case()["input"], scenario=SCENARIO_TIMEOUT
        )
        self.assertEqual(
            timeout_report.execution_result.final_state, STATE_TIMED_OUT
        )
        self.assertEqual(
            timeout_report.state_history[-1].to_state, STATE_TIMED_OUT
        )
        self.assertEqual(
            timeout_report.outcome_classification, OUTCOME_SIMULATED_TIMEOUT
        )
        self.assertTrue(validate_execution_report(timeout_report).valid)

        expired_report = evaluate_controlled_execution(
            build_execution_case(authorization_status="expired")["input"]
        )
        self.assertEqual(expired_report.execution_result.final_state, STATE_EXPIRED)
        self.assertEqual(expired_report.outcome_classification, OUTCOME_EXPIRED)

    def test_l3_provenance_trust_uses_neutral_module_with_compatibility_shim(self) -> None:
        self.assertIs(
            reporting_provenance_trust.build_external_trust_summary,
            build_external_trust_summary,
        )
        neutral_path = Path(reporting_provenance_trust.__file__).resolve()
        self.assertIn("reporting", neutral_path.parts)
        import batteryos.provenance_trust as neutral

        self.assertEqual(Path(neutral.__file__).resolve().parent.name, "batteryos")
        for relative in (
            "src/batteryos/acquisition_contract/validation.py",
            "src/batteryos/attestation/validation.py",
            "src/batteryos/execution/validation.py",
            "src/batteryos/validation_readiness/validation.py",
        ):
            text = (ROOT / relative).read_text(encoding="utf-8")
            self.assertNotIn("batteryos.reporting.provenance_trust", text)
            self.assertIn("batteryos.provenance_trust", text)

    def test_l4_disabled_executor_exposes_explicit_rejection_marker(self) -> None:
        result = DisabledRealExecutionBackend().execute()
        self.assertTrue(result.attempted_real_execution)
        self.assertTrue(result.real_execution_rejection_marker)
        self.assertTrue(result.rejected)
        self.assertFalse(result.accepted)
        self.assertFalse(result.execution_performed)
        self.assertTrue(result.to_dict()["attempted_real_execution"])

    def test_l5_phase4_policy_alias_is_fail_closed(self) -> None:
        self.assertIs(AcquisitionPolicy, Phase4HostAccessPolicy)
        policy = Phase4HostAccessPolicy(
            allow_host_device_access=True,
            approval_reference="caller-supplied",
        )
        self.assertFalse(policy.host_access_approved())


if __name__ == "__main__":
    unittest.main()
