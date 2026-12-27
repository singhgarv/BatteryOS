"""R2.7 final architecture audit and closure regression tests."""

import ast
import json
from pathlib import Path
import re
import unittest

from batteryos.integration import (
    bridge_capture_to_report,
    canonical_result_to_json,
    capture_to_json,
    evaluate_canonical_capture,
)
from batteryos.reporting import (
    PIPELINE_DEFERRED,
    PIPELINE_INVALID_INPUT,
    PIPELINE_UNAVAILABLE_EVIDENCE,
    analyze_trust_aware_report,
    report_to_json,
)

CAPTURE_ID = "44444444-4444-4444-8444-444444444444"
RUN_ID = "11111111-1111-4111-8111-111111111111"
BASE_TIMES = (
    "2026-10-22T12:00:00Z",
    "2026-10-22T12:00:10Z",
    "2026-10-22T12:00:20Z",
)
FLAG_VALUES = {
    "read_only": True,
    "advisory_only": True,
    "execution_performed": False,
    "hardware_validated": False,
    "hardware_observed": False,
    "host_access_performed": False,
    "trusted_host_observation": False,
}


def make_source(**overrides):
    source = {
        "source_id": "battery-1",
        "role": "battery",
        "status": "supplied",
        "provenance": "fixture",
        "transport": "platform",
        "device_kind": "battery",
        "source_root": "/fixture/root/battery-1",
        "units": {},
        "attributes": {"capacity": "capacity"},
        "issues": [],
    }
    source.update(overrides)
    return source


def make_record(index=0, **overrides):
    record = {
        "source_id": "battery-1",
        "status": "valid",
        "provenance": "fixture",
        "timestamp": BASE_TIMES[index % len(BASE_TIMES)],
        "measurements": {
            "battery_percent": 80 - index,
            "energy_now_wh": round(20.0 - index * 0.1, 3),
            "voltage_v": 12.0,
        },
        "units": {},
        "field_provenance": {},
        "issues": [],
    }
    record.update(overrides)
    return record


def make_bundle(**overrides):
    bundle = {
        "kind": "batteryos_linux_capture",
        "schema_version": 1,
        "capture_id": CAPTURE_ID,
        "capture_origin": "fixture",
        "provenance": "fixture",
        "status": "complete",
        "capture_metadata": {"test_name": "fixture-idle", "workload": "idle"},
        "sampling_interval_seconds": 10.0,
        "sources": [make_source()],
        "records": [make_record(i) for i in range(3)],
        "capture_issues": [],
    }
    bundle.update(overrides)
    return bundle


def make_manifest(provenance="fixture"):
    samples = []
    for index in range(3):
        samples.append(
            {
                "schema_version": 1,
                "timestamp": BASE_TIMES[index],
                "battery": {
                    "battery_level": 80 - index,
                    "energy_now_wh": round(20.0 - index * 0.1, 3),
                    "measurement_provenance": {"battery_level": provenance},
                },
                "source": {"record_source": provenance},
            }
        )
    return {
        "schema_version": 1,
        "run_id": RUN_ID,
        "state": "completed",
        "start_timestamp": BASE_TIMES[0],
        "end_timestamp": BASE_TIMES[2],
        "test_name": "r2-closure",
        "workload": {"name": "idle", "execution": "observe_only"},
        "telemetry_samples": samples,
        "configuration": {
            "telemetry_schema_version": 1,
            "telemetry_interval_seconds": 10.0,
        },
        "data_errors": [],
    }


class R2ArchitectureClosureTests(unittest.TestCase):
    def test_canonical_manifest_metadata_is_json_native_and_bounded(self):
        canonical = evaluate_canonical_capture(make_bundle())
        valid_environment = {
            "os_name": "Linux",
            "memory_total_bytes": 1024,
            "ambient_temperature_c": 25.0,
            "note": ["fixture", None, True],
        }
        valid = canonical.to_benchmark_manifest(
            run_id=CAPTURE_ID,
            test_name="valid",
            workload={
                "name": "idle",
                "description": "fixture",
                "start_timestamp": BASE_TIMES[0],
                "end_timestamp": BASE_TIMES[2],
            },
            environment=valid_environment,
        )
        self.assertEqual(valid["environment"], valid_environment)
        self.assertEqual(valid["workload"]["start_timestamp"], BASE_TIMES[0])
        json.dumps(valid, allow_nan=False)

        invalid_environments = (
            {"os_name": {1, 2}},
            {"os_name": float("nan")},
            {"os_name": "x" * 3000},
            {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": {"i": 1}}}}}}}}},
            {1: "non-string-key"},
        )
        for environment in invalid_environments:
            with self.subTest(environment=environment):
                with self.assertRaises(ValueError):
                    canonical.to_benchmark_manifest(
                        run_id=CAPTURE_ID,
                        test_name="invalid-env",
                        workload="idle",
                        environment=environment,
                    )
        for workload in (
            {"name": "idle", "start_timestamp": {1, 2}},
            {"name": "idle", "end_timestamp": 123},
            {"name": "idle", "description": "x" * 3000},
        ):
            with self.subTest(workload=workload):
                with self.assertRaises(ValueError):
                    canonical.to_benchmark_manifest(
                        run_id=CAPTURE_ID,
                        test_name="invalid-workload",
                        workload=workload,
                    )

    def test_final_public_workflows_keep_flags_and_trust_boundaries(self):
        usb_bundle = make_bundle(
            sources=[make_source(transport="usb", device_kind="battery")]
        )
        usb_bridge = bridge_capture_to_report(usb_bundle)
        self.assertIsNotNone(usb_bridge.report)
        self.assertEqual(usb_bridge.status, PIPELINE_DEFERRED)
        self.assertIsNone(usb_bridge.canonical_evaluation)

        platform_bundle = make_bundle()
        platform_canonical = evaluate_canonical_capture(platform_bundle)
        self.assertTrue(platform_canonical.valid)
        platform_bridge = bridge_capture_to_report(platform_bundle)
        self.assertIsNotNone(platform_bridge.report)
        self.assertIsNotNone(platform_bridge.canonical_evaluation)
        self.assertIsNone(platform_bridge.phase2_evaluation)
        self.assertEqual(
            platform_bridge.canonical_evaluation.sources[0].transport_support,
            "not_claimed",
        )

        unsupported = bridge_capture_to_report(
            make_bundle(sources=[make_source(transport="mystery-bus")])
        )
        self.assertEqual(unsupported.status, PIPELINE_INVALID_INPUT)
        self.assertIsNone(unsupported.report)

        kernel_report = analyze_trust_aware_report(make_manifest("kernel_reported"))
        trust = kernel_report.evidence_provenance["provenance_trust"]
        self.assertFalse(trust["trusted_host_observation"])
        self.assertTrue(trust["claimed_kernel_reported"])
        self.assertFalse(trust["hardware_observed"])

        for artifact in (usb_bridge, platform_bridge, unsupported):
            self.assertIn(
                artifact.status,
                {
                    PIPELINE_DEFERRED,
                    PIPELINE_INVALID_INPUT,
                    PIPELINE_UNAVAILABLE_EVIDENCE,
                },
            )
            for name, expected in FLAG_VALUES.items():
                self.assertIs(getattr(artifact, name), expected, name)
        for artifact in (usb_bridge.report, platform_bridge.report, kernel_report):
            self.assertIsNotNone(artifact)
            for name, expected in FLAG_VALUES.items():
                self.assertIs(getattr(artifact, name), expected, name)
                self.assertIs(artifact.to_dict()[name], expected, name)
        for payload in (
            json.loads(capture_to_json(platform_bridge)),
            json.loads(canonical_result_to_json(platform_canonical)),
            json.loads(report_to_json(kernel_report)),
        ):
            for name, expected in FLAG_VALUES.items():
                self.assertIs(payload[name], expected, name)
        self.assertFalse(
            json.loads(capture_to_json(platform_bridge))["report"][
                "evidence_provenance"
            ]["provenance_trust"]["trusted_host_observation"]
        )

    def test_r2_closure_documentation_and_project_structure_are_consistent(self):
        root = Path(__file__).resolve().parents[1]
        closure = (root / "docs/r2-architecture-closure.md").read_text(
            encoding="utf-8"
        )
        closure_folded = closure.casefold()
        for token in (
            "R2.0",
            "R2.7",
            "no live acquisition",
            "hardware validation",
            "R3",
            "prerequisite",
        ):
            self.assertIn(token.casefold(), closure_folded)
        status = (root / "docs/PROJECT_STATUS_AND_ARCHITECTURE.md").read_text(
            encoding="utf-8"
        )
        self.assertIn("27. [R2.7", status)
        self.assertIn("## 27. R2.7", status)
        readme = (root / "README.md").read_text(encoding="utf-8")
        self.assertIn("R2 Architecture Closure (R2.7)", readme)
        self.assertIn("docs/r2-architecture-closure.md", readme)
        structure = (root / "project_structure.txt").read_text(encoding="utf-8")
        self.assertIn("Reconciled through R2.7", structure)
        self.assertIn("r2-architecture-closure.md", structure)
        self.assertIn("test_r2_architecture_closure.py", structure)

    def test_static_architecture_boundaries_remain_closed(self):
        root = Path(__file__).resolve().parents[1]
        forbidden_imports = {
            "subprocess",
            "socket",
            "ssl",
            "http",
            "urllib",
            "requests",
            "ctypes",
            "os",
            "shutil",
            "power",
            "thermal",
            "settings",
            "boot",
            "shell",
            "ui",
            "apps",
            "commands",
            "system",
            "sensors",
            "batteryos.telemetry.collector",
            "batteryos.hardware.profile",
            "batteryos.daemon",
            "batteryos.cli.battery_d",
            "batteryos.cli.batteryctl",
        }
        packages = [
            root / "src/batteryos/integration",
            root / "src/batteryos/reporting",
        ]
        for package in packages:
            for path in package.rglob("*.py"):
                tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        modules = [alias.name for alias in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        modules = [node.module or ""]
                    else:
                        modules = []
                    for module in modules:
                        for forbidden in forbidden_imports:
                            self.assertFalse(
                                module == forbidden
                                or module.startswith(forbidden + "."),
                                f"{path} imports forbidden module {module}",
                            )
        bridge = (root / "src/batteryos/integration/report_bridge.py").read_text(
            encoding="utf-8"
        )
        self.assertIn("analyze_trust_aware_report(", bridge)
        self.assertIsNone(
            re.search(r"(?<!trust_aware_)\banalyze_report\s*\(", bridge)
        )
        canonical = (
            root / "src/batteryos/integration/canonical_evaluation.py"
        ).read_text(encoding="utf-8")
        for forbidden in (
            "check_device_eligibility",
            "evaluate_fixture_telemetry",
            "validate_telemetry",
        ):
            self.assertNotIn(forbidden, canonical)
        pipeline = (root / "src/batteryos/reporting/pipeline.py").read_text(
            encoding="utf-8"
        )
        for wrapper in (
            "build_trust_aware_baseline_dataset(",
            "compare_trust_aware_run_to_baseline(",
            "analyze_trust_aware_battery_run(",
            "evaluate_trust_aware_policy(",
        ):
            self.assertIn(wrapper, pipeline)
        devices = (
            root / "src/batteryos/telemetry/linux_validation/devices.py"
        ).read_text(encoding="utf-8")
        self.assertIn('USB_TRANSPORT = "usb"', devices)
        self.assertIn("transport.strip().casefold() != USB_TRANSPORT", devices)
        for cli_name in ("capture_cli.py", "report_cli.py"):
            cli = (root / "src/batteryos/cli" / cli_name).read_text(encoding="utf-8")
            self.assertIn("is_protected_host_path", cli)


if __name__ == "__main__":
    unittest.main()
