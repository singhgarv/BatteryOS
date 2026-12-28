"""V0.5 deployment-mode boundary, static-audit and compatibility tests."""

import ast
import dataclasses
from pathlib import Path
import unittest

from batteryos.deployment_policy import (
    DEPLOYMENT_MODE_DEVELOPMENT,
    DEPLOYMENT_MODE_PRODUCTION,
    DEPLOYMENT_MODE_SOFTWARE_VALIDATION,
    DEPLOYMENT_MODE_SYNTHETIC_TESTING,
    DeploymentPolicy,
    evaluate_deployment_configuration,
    production_provisioning_requirements,
)
from batteryos.execution import OUTCOME_SIMULATED_SUCCESS, evaluate_controlled_execution
from batteryos.telemetry.linux_acquisition.config import AcquisitionPolicy
from batteryos.trust import (
    TRUST_REASON_CONFIGURATION_BYPASS_FORBIDDEN,
    TRUST_REASON_CONFIGURATION_INVALID,
    TRUST_REASON_CONFIGURATION_MISSING,
    TRUST_REASON_CONFIGURATION_MODE_INVALID,
    TRUST_REASON_PRODUCTION_OPERATIONS_FORBIDDEN,
    TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE,
)
from commands.registry import execute_command
from legacy_quarantine import REASON_SLEEP_DISABLED
from tests.test_execution import build_execution_case

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_IMPORT_ROOTS = {
    "os",
    "subprocess",
    "socket",
    "ssl",
    "http",
    "urllib",
    "pathlib",
    "shutil",
    "ctypes",
    "importlib",
    "pickle",
    "tempfile",
    "multiprocessing",
    "pty",
}
FORBIDDEN_CALLS = {"open", "eval", "exec", "compile", "__import__"}
FORBIDDEN_ATTRIBUTE_CALLS = {
    "system",
    "popen",
    "Popen",
    "check_output",
    "check_call",
    "write_text",
    "write_bytes",
    "writelines",
    "import_module",
}


class DeploymentConfigurationBoundaryTests(unittest.TestCase):
    def test_safe_modes_preserve_fixed_offline_boundaries(self) -> None:
        for mode in (
            DEPLOYMENT_MODE_DEVELOPMENT,
            DEPLOYMENT_MODE_SYNTHETIC_TESTING,
            DEPLOYMENT_MODE_SOFTWARE_VALIDATION,
        ):
            result = evaluate_deployment_configuration({"mode": mode})
            self.assertTrue(result.valid, [i.to_dict() for i in result.issues])
            self.assertFalse(result.operational)
            self.assertFalse(result.fail_closed)
            policy = result.policy
            self.assertEqual(policy.mode, mode)
            self.assertFalse(policy.real_acquisition_enabled)
            self.assertFalse(policy.real_acquisition_available)
            self.assertFalse(policy.real_execution_enabled)
            self.assertFalse(policy.real_execution_available)
            self.assertFalse(policy.legacy_controls_enabled)
            self.assertFalse(policy.untrusted_anchor_override_allowed)
            self.assertFalse(policy.unverified_authorization_allowed)
            self.assertFalse(policy.production_mode_activation_allowed)
            self.assertTrue(policy.synthetic_trust_allowed)
            self.assertEqual(
                policy.trusted_time_required,
                mode == DEPLOYMENT_MODE_SOFTWARE_VALIDATION,
            )

        for field_name in (
            "real_acquisition_enabled",
            "real_execution_enabled",
            "legacy_controls_enabled",
            "untrusted_anchor_override_allowed",
            "unverified_authorization_allowed",
            "production_mode_activation_allowed",
        ):
            with self.assertRaises((TypeError, ValueError)):
                dataclasses.replace(
                    DeploymentPolicy(mode=DEPLOYMENT_MODE_DEVELOPMENT),
                    **{field_name: True},
                )

    def test_production_mode_is_recognized_but_always_fail_closed(self) -> None:
        result = evaluate_deployment_configuration(
            {"mode": DEPLOYMENT_MODE_PRODUCTION}
        )
        self.assertFalse(result.valid)
        self.assertTrue(result.fail_closed)
        self.assertFalse(result.operational)
        self.assertTrue(result.metadata["production_blocked"])
        self.assertIn(
            TRUST_REASON_PRODUCTION_TRUST_UNAVAILABLE,
            result.reason_codes,
        )
        self.assertIn(
            TRUST_REASON_PRODUCTION_OPERATIONS_FORBIDDEN,
            result.reason_codes,
        )
        self.assertEqual(result.policy.mode, DEPLOYMENT_MODE_PRODUCTION)
        self.assertFalse(result.policy.synthetic_trust_allowed)
        self.assertTrue(result.policy.production_trust_required)
        self.assertTrue(result.policy.trusted_time_required)
        self.assertFalse(result.policy.real_acquisition_enabled)
        self.assertFalse(result.policy.real_execution_enabled)
        self.assertFalse(result.policy.legacy_controls_enabled)
        self.assertFalse(result.policy.production_mode_activation_allowed)
        requirements = "\n".join(production_provisioning_requirements())
        self.assertIn("custody", requirements)
        self.assertIn("trusted-time", requirements)
        self.assertIn("Linux adapter", requirements)

    def test_configuration_environment_and_cli_cannot_bypass_boundaries(self) -> None:
        missing = evaluate_deployment_configuration(None)
        self.assertFalse(missing.valid)
        self.assertTrue(missing.fail_closed)
        self.assertIn(TRUST_REASON_CONFIGURATION_MISSING, missing.reason_codes)

        invalid = evaluate_deployment_configuration("development")
        self.assertFalse(invalid.valid)
        self.assertIn(TRUST_REASON_CONFIGURATION_INVALID, invalid.reason_codes)

        unknown_config = evaluate_deployment_configuration(
            {"mode": "development", "enable_real_acquisition": True}
        )
        self.assertFalse(unknown_config.valid)
        self.assertIn(
            TRUST_REASON_CONFIGURATION_BYPASS_FORBIDDEN,
            unknown_config.reason_codes,
        )

        environment_override = evaluate_deployment_configuration(
            {"mode": "development"},
            environment={"BATTERYOS_ENABLE_REAL_ACQUISITION": "1"},
        )
        self.assertFalse(environment_override.valid)
        self.assertIn(
            TRUST_REASON_CONFIGURATION_BYPASS_FORBIDDEN,
            environment_override.reason_codes,
        )

        ignored_environment = evaluate_deployment_configuration(
            {"mode": "development"},
            environment={"PATH": "/usr/bin"},
        )
        self.assertTrue(ignored_environment.valid)
        self.assertIn("PATH", ignored_environment.metadata["environment_overrides_ignored"])

        cli_override = evaluate_deployment_configuration(
            {"mode": "development"},
            command_line=["--enable-real-execution"],
        )
        self.assertFalse(cli_override.valid)
        self.assertIn(
            TRUST_REASON_CONFIGURATION_BYPASS_FORBIDDEN,
            cli_override.reason_codes,
        )

        cli_mode = evaluate_deployment_configuration(
            {"mode": "development"},
            command_line=["--mode=development"],
        )
        self.assertTrue(cli_mode.valid)

        conflicting = evaluate_deployment_configuration(
            {"mode": "development"},
            command_line=["--mode=synthetic_testing"],
        )
        self.assertFalse(conflicting.valid)
        self.assertIn(TRUST_REASON_CONFIGURATION_INVALID, conflicting.reason_codes)

        unsupported_mode = evaluate_deployment_configuration({"mode": "live"})
        self.assertFalse(unsupported_mode.valid)
        self.assertIn(
            TRUST_REASON_CONFIGURATION_MODE_INVALID,
            unsupported_mode.reason_codes,
        )

    def test_existing_execution_authorization_and_legacy_quarantine_remain_intact(self) -> None:
        base = build_execution_case()
        self.assertEqual(len(base["authorization"].authorization_digest), 64)
        report = evaluate_controlled_execution(base["input"])
        self.assertEqual(report.outcome_classification, OUTCOME_SIMULATED_SUCCESS)
        self.assertFalse(report.execution_performed)
        self.assertFalse(report.real_execution_available)
        self.assertFalse(report.host_access_performed)
        self.assertFalse(report.grants_os_privileges)

        self.assertIn(REASON_SLEEP_DISABLED, execute_command("sleep"))
        legacy_policy = AcquisitionPolicy(
            allow_host_device_access=True,
            approval_reference="caller-supplied",
        )
        self.assertFalse(legacy_policy.host_access_approved())

    def test_static_trust_and_deployment_modules_have_no_host_execution_paths(self) -> None:
        paths = sorted((ROOT / "src" / "batteryos" / "trust").glob("*.py"))
        paths.append(ROOT / "src" / "batteryos" / "deployment_policy.py")
        self.assertGreaterEqual(len(paths), 8)
        for path in paths:
            tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    modules = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom):
                    modules = [node.module or ""]
                else:
                    modules = []
                for module in modules:
                    root_name = module.split(".", 1)[0]
                    self.assertNotIn(
                        root_name,
                        FORBIDDEN_IMPORT_ROOTS,
                        f"{path} imports forbidden module {module}",
                    )
                if not isinstance(node, ast.Call):
                    continue
                function = node.func
                if isinstance(function, ast.Name):
                    self.assertNotIn(
                        function.id,
                        FORBIDDEN_CALLS,
                        f"{path}:{node.lineno} calls {function.id}",
                    )
                elif isinstance(function, ast.Attribute):
                    self.assertNotIn(
                        function.attr,
                        FORBIDDEN_ATTRIBUTE_CALLS,
                        f"{path}:{node.lineno} calls .{function.attr}",
                    )


if __name__ == "__main__":
    unittest.main()
