"""R3.3 in-memory simulated reader and filesystem threat-control tests."""

import json
import unittest

from batteryos.acquisition_simulator import (
    SIMULATED_READ_CONTAINMENT_FAILURE,
    SIMULATED_READ_DENIED,
    SIMULATED_READ_INVALID_PATH,
    SIMULATED_READ_MALFORMED,
    SIMULATED_READ_OK,
    SIMULATED_READ_PERMISSION_DENIED,
    SIMULATED_READ_RACE_DETECTED,
    SIMULATED_READ_RESOURCE_LIMIT,
    SIMULATED_READ_STALE_NODE,
    SIMULATED_READ_SYMLINK_REJECTED,
    SIMULATED_READ_UNEXPECTED_NODE,
    SIMULATED_READ_UNKNOWN_INTERFACE,
    SimulatedAcquisitionReader,
    SimulatedReadLimits,
    SimulatedReadResult,
    SimulatedSourceBinding,
    VirtualFilesystem,
    VirtualFilesystemLimitError,
    VirtualFilesystemLimits,
)

POLICY_ID = "policy-sim-1"
ALLOWLIST_ID = "allowlist-sim-1"
APPROVAL_ID = "approval-sim-1"
REQUEST_ID = "request-sim-1"
DEVICE_ID = "battery-device-1"
SOURCE_ID = "battery-1"
INTERFACE_ID = "battery.capacity"
METRIC = "battery_percent"
ROOT = "/virtual/battery"
TARGET = "/virtual/battery/capacity"
NOW = "2026-10-22T12:00:00Z"
LATER = "2026-10-22T13:00:00Z"
EXPIRED = "2026-10-22T14:00:00Z"


def make_policy(**overrides):
    policy = {
        "kind": "batteryos_acquisition_policy",
        "schema_version": 1,
        "policy_id": POLICY_ID,
        "policy_version": 1,
        "allowed_modes": ["simulated", "fixture", "read_only"],
        "allowed_device_kinds": ["battery", "ac"],
        "allowed_source_kinds": ["battery", "ac"],
        "allowed_metrics": [METRIC],
        "allowed_interfaces": [INTERFACE_ID],
        "allowlist_ids": [ALLOWLIST_ID],
        "allowed_source_roots": [ROOT],
        "min_sampling_interval_seconds": 1.0,
        "max_sampling_interval_seconds": 60.0,
        "max_session_duration_seconds": 300.0,
        "max_measurements": 50,
        "max_payload_bytes": 5000,
        "require_approval": True,
        "valid_from": NOW,
        "expires_at": EXPIRED,
    }
    policy.update(overrides)
    return policy


def make_allowlist(entry_overrides=None, **overrides):
    entry = {
        "interface_id": INTERFACE_ID,
        "metric": METRIC,
        "device_scope": [DEVICE_ID],
        "source_scope": [SOURCE_ID],
        "expected_format": "decimal",
        "expected_unit": "percent",
        "source_root": ROOT,
        "denied": False,
    }
    if entry_overrides:
        entry.update(entry_overrides)
    allowlist = {
        "kind": "batteryos_acquisition_allowlist",
        "schema_version": 1,
        "allowlist_id": ALLOWLIST_ID,
        "allowlist_version": 1,
        "entries": [entry],
        "denied_interfaces": ["battery.brightness"],
    }
    allowlist.update(overrides)
    return allowlist


def make_approval(**overrides):
    approval = {
        "kind": "batteryos_acquisition_approval",
        "approval_id": APPROVAL_ID,
        "requested_operation": "read_snapshot",
        "policy_id": POLICY_ID,
        "policy_version": 1,
        "issuing_authority": "fixture-authority",
        "created_at": NOW,
        "expires_at": LATER,
        "target_device_ids": [DEVICE_ID],
        "target_source_ids": [SOURCE_ID],
        "target_metrics": [METRIC],
        "target_interfaces": [INTERFACE_ID],
        "status": "approved",
        "revoked": False,
    }
    approval.update(overrides)
    return approval


def make_request(**overrides):
    request = {
        "kind": "batteryos_acquisition_request",
        "request_id": REQUEST_ID,
        "operation": "read_snapshot",
        "mode": "simulated",
        "device_id": DEVICE_ID,
        "source_id": SOURCE_ID,
        "device_kind": "battery",
        "source_kind": "battery",
        "metric": METRIC,
        "interface_id": INTERFACE_ID,
        "requested_sampling_interval_seconds": 10.0,
        "requested_session_duration_seconds": 60.0,
        "requested_measurement_count": 1,
        "requested_payload_bytes": 100,
        "expected_format": "decimal",
        "expected_unit": "percent",
        "policy_id": POLICY_ID,
        "policy_version": 1,
        "request_timestamp": NOW,
    }
    request.update(overrides)
    return request


def make_binding(**overrides):
    binding = {
        "binding_id": "binding-sim-1",
        "source_id": SOURCE_ID,
        "device_id": DEVICE_ID,
        "interface_id": INTERFACE_ID,
        "metric": METRIC,
        "virtual_path": TARGET,
        "source_root": ROOT,
        "device_kind": "battery",
        "source_kind": "battery",
        "expected_format": "decimal",
        "expected_unit": "percent",
        "provenance": "synthetic",
    }
    binding.update(overrides)
    return SimulatedSourceBinding(**binding)


def build_case(**kwargs):
    vfs_limits = kwargs.pop("vfs_limits", None)
    limits = kwargs.pop("limits", None)
    race_hooks = kwargs.pop("race_hooks", None)
    bindings = kwargs.pop("bindings", None)
    vfs = VirtualFilesystem(limits=vfs_limits)
    battery = vfs.add_directory(vfs.root_id, "battery")
    file_id = vfs.add_file(battery, "capacity", "87")
    other = vfs.add_directory(vfs.root_id, "other")
    secret_id = vfs.add_file(other, "secret", "42")
    binding = make_binding()
    reader = SimulatedAcquisitionReader(
        vfs,
        limits=limits,
        source_bindings=tuple(bindings) if bindings is not None else (binding,),
        race_hooks=race_hooks,
    )
    return {
        "vfs": vfs,
        "battery": battery,
        "file_id": file_id,
        "other": other,
        "secret_id": secret_id,
        "binding": binding,
        "reader": reader,
    }


_DEFAULT_APPROVAL = object()


def read_case(
    reader,
    request=None,
    policy=None,
    allowlist=None,
    approval=_DEFAULT_APPROVAL,
    **kwargs,
):
    effective_approval = (
        make_approval() if approval is _DEFAULT_APPROVAL else approval
    )
    return reader.read(
        request or make_request(),
        policy or make_policy(),
        allowlist or make_allowlist(),
        effective_approval,
        **kwargs,
    )


class R33SimulatedReaderTests(unittest.TestCase):
    def test_successful_simulated_read_builds_untrusted_synthetic_result(self):
        case = build_case()
        reader = case["reader"]
        result = read_case(reader)
        self.assertEqual(result.status, SIMULATED_READ_OK)
        self.assertTrue(result.success)
        self.assertIn("simulator.read_ok", result.reason_codes)
        self.assertEqual(result.content, b"87")
        self.assertEqual(result.content_bytes, 2)
        self.assertEqual(result.node_id, case["file_id"])
        self.assertEqual(result.filesystem_generation, case["vfs"].generation)
        self.assertEqual(result.measurement.provenance, "synthetic")
        self.assertEqual(result.measurement.status, "valid")
        self.assertEqual(result.measurement.value, 87.0)
        self.assertEqual(result.measurement.unit, "percent")
        self.assertEqual(result.measurement.metadata["simulated"], True)
        self.assertIsNotNone(result.session)
        self.assertEqual(result.session.capture_origin, "synthetic")
        self.assertEqual(result.session.measurements[0].provenance, "synthetic")
        self.assertEqual(result.policy_decision.decision, "allowed")
        self.assertTrue(result.simulated)
        self.assertTrue(result.offline_only)
        self.assertFalse(result.real_filesystem_access_performed)
        self.assertFalse(result.grants_hardware_access)
        self.assertTrue(result.metadata["simulated"])
        for name, expected in (
            ("hardware_observed", False),
            ("hardware_validated", False),
            ("host_access_performed", False),
            ("trusted_host_observation", False),
            ("read_only", True),
            ("advisory_only", True),
            ("execution_performed", False),
        ):
            self.assertIs(getattr(result, name), expected, name)
            self.assertIs(result.to_dict()[name], expected, name)

        second = read_case(case["reader"])
        self.assertEqual(second.to_dict(), result.to_dict())
        payload = json.loads(
            json.dumps(result.to_dict(), sort_keys=True, allow_nan=False)
        )
        self.assertEqual(payload["status"], SIMULATED_READ_OK)
        self.assertFalse(payload["hardware_observed"])
        self.assertFalse(payload["trusted_host_observation"])
        self.assertTrue(payload["simulated"])

        with self.assertRaises(TypeError):
            result.metadata["x"] = True
        for flag in (
            "simulated",
            "offline_only",
            "real_filesystem_access_performed",
            "hardware_observed",
            "hardware_validated",
            "host_access_performed",
            "trusted_host_observation",
            "read_only",
            "advisory_only",
            "execution_performed",
            "grants_hardware_access",
        ):
            with self.assertRaises(TypeError):
                SimulatedReadResult(status=SIMULATED_READ_OK, success=True, **{flag: True})

    def test_virtual_filesystem_nodes_handles_mutations_and_limits(self):
        limits = VirtualFilesystemLimits(max_nodes=5, max_directory_depth=3, max_file_size=8)
        vfs = VirtualFilesystem(limits=limits)
        directory = vfs.add_directory(vfs.root_id, "dir")
        file_id = vfs.add_file(directory, "number", b"12")
        handle = vfs.handle(file_id)
        self.assertTrue(vfs.handle_is_current(handle))
        self.assertEqual(vfs.synthetic_path(file_id), "/virtual/dir/number")
        self.assertEqual(vfs.resolve_virtual_path("/virtual/dir/number"), file_id)
        self.assertTrue(vfs.is_within(file_id, directory))
        self.assertTrue(vfs.is_within(file_id, vfs.root_id))
        with self.assertRaises(ValueError):
            vfs.add_directory(vfs.root_id, "dir")
        with self.assertRaises(ValueError):
            vfs.add_file(directory, "bad/name", "1")
        with self.assertRaises(VirtualFilesystemLimitError):
            vfs.add_file(directory, "too-large", b"123456789")

        replacement = vfs.replace_file(file_id, b"34")
        self.assertNotEqual(replacement, file_id)
        self.assertIsNone(vfs.get_node(file_id))
        self.assertFalse(vfs.handle_is_current(handle))
        self.assertTrue(vfs.is_within(replacement, directory))
        replaced_dir = vfs.replace_directory(directory)
        self.assertIsNone(vfs.get_node(directory))
        self.assertIsNone(vfs.get_node(replacement))
        self.assertEqual(vfs.get_node(replaced_dir).kind, "directory")
        vfs.remove_node(replaced_dir)
        self.assertIsNone(vfs.get_node(replaced_dir))

        depth_vfs = VirtualFilesystem(
            limits=VirtualFilesystemLimits(max_directory_depth=2)
        )
        first = depth_vfs.add_directory(depth_vfs.root_id, "a")
        second = depth_vfs.add_directory(first, "b")
        with self.assertRaises(VirtualFilesystemLimitError):
            depth_vfs.add_directory(second, "c")
        node_vfs = VirtualFilesystem(limits=VirtualFilesystemLimits(max_nodes=3))
        node_vfs.add_directory(node_vfs.root_id, "a")
        node_vfs.add_directory(node_vfs.root_id, "b")
        with self.assertRaises(VirtualFilesystemLimitError):
            node_vfs.add_directory(node_vfs.root_id, "c")

        permission_vfs = VirtualFilesystem()
        denied = permission_vfs.add_directory(
            permission_vfs.root_id, "denied", permissions="denied"
        )
        self.assertEqual(permission_vfs.get_node(denied).permissions, "denied")
        with self.assertRaises(PermissionError):
            permission_vfs.add_file(denied, "child", "1")

    def test_policy_allowlist_and_approval_denials_fail_closed(self):
        case = build_case()
        reader = case["reader"]
        cases = (
            (
                "no_approval",
                make_request(),
                make_policy(),
                make_allowlist(),
                None,
                "approval.required",
            ),
            (
                "pending",
                make_request(),
                make_policy(),
                make_allowlist(),
                make_approval(status="pending"),
                "approval.pending",
            ),
            (
                "expired_status",
                make_request(),
                make_policy(),
                make_allowlist(),
                make_approval(status="expired"),
                "approval.expired",
            ),
            (
                "revoked_status",
                make_request(),
                make_policy(),
                make_allowlist(),
                make_approval(status="revoked", revoked=True),
                "approval.revoked",
            ),
            (
                "expired_time",
                make_request(),
                make_policy(),
                make_allowlist(),
                make_approval(),
                "approval.expired",
            ),
            (
                "approval_scope",
                make_request(),
                make_policy(),
                make_allowlist(),
                make_approval(target_source_ids=["other-source"]),
                "approval.source_scope_mismatch",
            ),
            (
                "policy_expired",
                make_request(request_timestamp="2026-10-22T15:00:00Z"),
                make_policy(),
                make_allowlist(),
                make_approval(),
                "policy.expired",
            ),
            (
                "allowlist_mismatch",
                make_request(),
                make_policy(allowed_interfaces=["other.interface"]),
                make_allowlist(),
                make_approval(),
                "allowlist.interface_not_allowed",
            ),
            (
                "approval_operation",
                make_request(),
                make_policy(),
                make_allowlist(),
                make_approval(requested_operation="read_telemetry"),
                "approval.operation_mismatch",
            ),
        )
        for name, request, policy, allowlist, approval, expected in cases:
            with self.subTest(case=name):
                evaluated_at = (
                    "2026-10-22T13:30:00Z" if name == "expired_time" else None
                )
                result = read_case(
                    reader,
                    request=request,
                    policy=policy,
                    allowlist=allowlist,
                    approval=approval,
                    evaluated_at=evaluated_at,
                )
                self.assertEqual(result.status, SIMULATED_READ_DENIED)
                self.assertFalse(result.success)
                self.assertIn(expected, result.reason_codes)
                self.assertIsNone(result.measurement)
                self.assertIsNone(result.session)
                self.assertEqual(result.content, b"")
                self.assertIsNotNone(result.policy_decision)
                self.assertFalse(result.policy_decision.allowed)

    def test_virtual_path_validation_traversal_and_absolute_escape(self):
        case = build_case()
        reader = case["reader"]
        paths = (
            "/etc/passwd",
            "/virtual/../etc/passwd",
            "/virtual/battery/../battery/capacity",
            "virtual/battery/capacity",
            "/virtual//battery/capacity",
            "/virtual/./battery/capacity",
            "/virtual/~root/capacity",
        )
        for virtual_path in paths:
            with self.subTest(virtual_path=virtual_path):
                binding = make_binding(virtual_path=virtual_path)
                test_reader = SimulatedAcquisitionReader(
                    case["vfs"], source_bindings=(binding,)
                )
                result = read_case(test_reader)
                self.assertEqual(result.status, SIMULATED_READ_INVALID_PATH)
                self.assertFalse(result.success)
                self.assertIsNone(result.measurement)
                self.assertEqual(result.content, b"")

        root_escape = make_binding(source_root="/etc")
        test_reader = SimulatedAcquisitionReader(
            case["vfs"], source_bindings=(root_escape,)
        )
        result = read_case(test_reader)
        self.assertEqual(result.status, SIMULATED_READ_INVALID_PATH)
        self.assertFalse(result.success)

        directory_target = make_binding(virtual_path=ROOT)
        test_reader = SimulatedAcquisitionReader(
            case["vfs"], source_bindings=(directory_target,)
        )
        result = read_case(test_reader)
        self.assertEqual(result.status, SIMULATED_READ_UNEXPECTED_NODE)
        self.assertFalse(result.success)
        self.assertIsNone(result.measurement)

    def test_containment_and_symbolic_link_rejections(self):
        case = build_case()
        vfs = case["vfs"]
        outside = make_binding(virtual_path="/virtual/other/secret")
        reader = SimulatedAcquisitionReader(vfs, source_bindings=(outside,))
        result = read_case(reader)
        self.assertEqual(result.status, SIMULATED_READ_CONTAINMENT_FAILURE)
        self.assertFalse(result.success)
        self.assertIsNone(result.measurement)

        escape_link = vfs.add_symlink(case["battery"], "escape", "/virtual/other/secret")
        for name, path in (
            ("escape", "/virtual/battery/escape"),
            ("absolute_virtual_link", "/virtual/battery/escape"),
        ):
            with self.subTest(link=name):
                binding = make_binding(virtual_path=path)
                reader = SimulatedAcquisitionReader(vfs, source_bindings=(binding,))
                result = read_case(reader)
                self.assertEqual(result.status, SIMULATED_READ_SYMLINK_REJECTED)
                self.assertIn("simulator.symlink_traversal", result.reason_codes)
                self.assertIsNone(result.measurement)

        nested_dir = vfs.add_directory(vfs.root_id, "linkdir")
        vfs.add_symlink(nested_dir, "nested", "/virtual/battery/capacity")
        nested_binding = make_binding(
            virtual_path="/virtual/linkdir/nested", source_root="/virtual/linkdir"
        )
        reader = SimulatedAcquisitionReader(vfs, source_bindings=(nested_binding,))
        result = read_case(reader)
        self.assertEqual(result.status, SIMULATED_READ_SYMLINK_REJECTED)

        cycle_dir = vfs.add_directory(vfs.root_id, "cycle")
        vfs.add_symlink(cycle_dir, "self", "/virtual/cycle/self")
        cycle_binding = make_binding(
            virtual_path="/virtual/cycle/self", source_root="/virtual/cycle"
        )
        reader = SimulatedAcquisitionReader(vfs, source_bindings=(cycle_binding,))
        result = read_case(reader)
        self.assertEqual(result.status, SIMULATED_READ_SYMLINK_REJECTED)

        root_link = vfs.add_symlink(vfs.root_id, "linkedroot", "/virtual/battery")
        root_link_binding = make_binding(
            virtual_path="/virtual/linkedroot/capacity",
            source_root="/virtual/linkedroot",
        )
        reader = SimulatedAcquisitionReader(vfs, source_bindings=(root_link_binding,))
        result = read_case(reader)
        self.assertEqual(result.status, SIMULATED_READ_SYMLINK_REJECTED)
        self.assertIsNotNone(escape_link)

    def test_replacement_removal_content_and_hook_race_detection(self):
        case = build_case()
        vfs = case["vfs"]
        file_id = case["file_id"]
        battery = case["battery"]
        handle = vfs.handle(file_id)
        self.assertTrue(vfs.handle_is_current(handle))
        replacement = vfs.replace_file(file_id, b"34")
        self.assertFalse(vfs.handle_is_current(handle))
        self.assertNotEqual(replacement, file_id)
        self.assertEqual(
            vfs.resolve_virtual_path(TARGET), replacement
        )

        file_case = build_case()
        file_reader = SimulatedAcquisitionReader(
            file_case["vfs"],
            source_bindings=(file_case["binding"],),
            race_hooks={
                REQUEST_ID: lambda fs: fs.replace_file(
                    file_case["file_id"], b"99"
                )
            },
        )
        result = read_case(file_reader)
        self.assertEqual(result.status, SIMULATED_READ_RACE_DETECTED)
        self.assertIn("simulator.target_replaced", result.reason_codes)
        self.assertIsNone(result.measurement)
        self.assertEqual(result.content, b"")

        directory_case = build_case()
        directory_reader = SimulatedAcquisitionReader(
            directory_case["vfs"],
            source_bindings=(directory_case["binding"],),
            race_hooks={
                REQUEST_ID: lambda fs: fs.replace_directory(
                    directory_case["battery"]
                )
            },
        )
        result = read_case(directory_reader)
        self.assertEqual(result.status, SIMULATED_READ_RACE_DETECTED)
        self.assertIn("simulator.directory_replaced", result.reason_codes)
        self.assertIsNone(result.measurement)

        removal_case = build_case()
        removal_reader = SimulatedAcquisitionReader(
            removal_case["vfs"],
            source_bindings=(removal_case["binding"],),
            race_hooks={
                REQUEST_ID: lambda fs: fs.remove_node(removal_case["file_id"])
            },
        )
        result = read_case(removal_reader)
        self.assertEqual(result.status, SIMULATED_READ_STALE_NODE)
        self.assertIn("simulator.node_removed", result.reason_codes)
        self.assertIsNone(result.measurement)

        content_case = build_case()
        content_reader = SimulatedAcquisitionReader(
            content_case["vfs"],
            source_bindings=(content_case["binding"],),
            race_hooks={
                REQUEST_ID: lambda fs: setattr(
                    fs.get_node(content_case["file_id"]), "content", b"99"
                )
            },
        )
        result = read_case(content_reader)
        self.assertEqual(result.status, SIMULATED_READ_RACE_DETECTED)
        self.assertIn("simulator.content_changed", result.reason_codes)
        self.assertIsNone(result.measurement)

        error_case = build_case()
        error_reader = SimulatedAcquisitionReader(
            error_case["vfs"],
            source_bindings=(error_case["binding"],),
            race_hooks={REQUEST_ID: lambda fs: (_ for _ in ()).throw(RuntimeError())},
        )
        result = read_case(error_reader)
        self.assertEqual(result.status, SIMULATED_READ_RACE_DETECTED)
        self.assertIn("simulator.race_hook_error", result.reason_codes)
        self.assertIsNone(result.measurement)
        self.assertIsNotNone(battery)

    def test_permission_denied_conditions(self):
        file_case = build_case()
        file_case["vfs"].set_permission(file_case["file_id"], "denied")
        result = read_case(file_case["reader"])
        self.assertEqual(result.status, SIMULATED_READ_PERMISSION_DENIED)
        self.assertIn("simulator.permission_denied", result.reason_codes)
        self.assertIsNone(result.measurement)

        root_case = build_case()
        root_case["vfs"].set_permission(root_case["battery"], "denied")
        result = read_case(root_case["reader"])
        self.assertEqual(result.status, SIMULATED_READ_PERMISSION_DENIED)
        self.assertIsNone(result.measurement)

        root_node_case = build_case()
        root_node_case["vfs"].set_permission(
            root_node_case["vfs"].root_id, "denied"
        )
        result = read_case(root_node_case["reader"])
        self.assertEqual(result.status, SIMULATED_READ_PERMISSION_DENIED)
        self.assertIsNone(result.measurement)

    def test_unknown_interface_and_conflicting_source_identities(self):
        case = build_case()
        second_entry = {
            "interface_id": "battery.unknown",
            "metric": "battery_unknown_metric",
            "device_scope": [DEVICE_ID],
            "source_scope": [SOURCE_ID],
            "expected_format": "decimal",
            "expected_unit": "percent",
            "source_root": ROOT,
            "denied": False,
        }
        policy = make_policy(
            allowed_interfaces=[INTERFACE_ID, "battery.unknown"],
            allowed_metrics=[METRIC, "battery_unknown_metric"],
        )
        allowlist = make_allowlist(
            entries=[make_allowlist()["entries"][0], second_entry]
        )
        request = make_request(
            request_id="request-unknown",
            interface_id="battery.unknown",
            metric="battery_unknown_metric",
        )
        approval = make_approval(
            target_interfaces=[INTERFACE_ID, "battery.unknown"],
            target_metrics=[METRIC, "battery_unknown_metric"],
        )
        result = read_case(
            case["reader"],
            request=request,
            policy=policy,
            allowlist=allowlist,
            approval=approval,
        )
        self.assertEqual(result.status, SIMULATED_READ_UNKNOWN_INTERFACE)
        self.assertIn("simulator.unknown_interface", result.reason_codes)
        self.assertIsNone(result.measurement)

        conflicting_bindings = (
            make_binding(),
            make_binding(
                binding_id="binding-sim-2",
                interface_id="battery.other",
                metric="battery_other",
                virtual_path="/virtual/other/secret",
                device_id="other-device",
            ),
        )
        conflict_reader = SimulatedAcquisitionReader(
            case["vfs"], source_bindings=conflicting_bindings
        )
        result = read_case(conflict_reader)
        self.assertEqual(result.status, SIMULATED_READ_DENIED)
        self.assertIn("simulator.source_identity_conflict", result.reason_codes)
        self.assertIsNone(result.measurement)

    def test_multiple_sources_and_devices_are_separately_bound(self):
        vfs = VirtualFilesystem()
        battery = vfs.add_directory(vfs.root_id, "battery")
        battery_file = vfs.add_file(battery, "capacity", "87")
        other = vfs.add_directory(vfs.root_id, "other")
        other_file = vfs.add_file(other, "secret", "42")
        binding_one = make_binding()
        binding_two = make_binding(
            binding_id="binding-sim-2",
            source_id="other-1",
            device_id="other-device",
            interface_id="ac.online",
            metric="ac_online",
            virtual_path="/virtual/other/secret",
            source_root="/virtual/other",
            device_kind="ac",
            source_kind="ac",
            expected_format="decimal",
            expected_unit="percent",
        )
        policy = make_policy(
            allowed_device_kinds=["battery", "ac"],
            allowed_source_kinds=["battery", "ac"],
            allowed_interfaces=[INTERFACE_ID, "ac.online"],
            allowed_metrics=[METRIC, "ac_online"],
            allowed_source_roots=[ROOT, "/virtual/other"],
        )
        second_entry = {
            "interface_id": "ac.online",
            "metric": "ac_online",
            "device_scope": ["other-device"],
            "source_scope": ["other-1"],
            "expected_format": "decimal",
            "expected_unit": "percent",
            "source_root": "/virtual/other",
            "denied": False,
        }
        allowlist = make_allowlist(
            entries=[make_allowlist()["entries"][0], second_entry]
        )
        approval = make_approval(
            target_device_ids=[DEVICE_ID, "other-device"],
            target_source_ids=[SOURCE_ID, "other-1"],
            target_metrics=[METRIC, "ac_online"],
            target_interfaces=[INTERFACE_ID, "ac.online"],
        )
        reader = SimulatedAcquisitionReader(
            vfs, source_bindings=(binding_one, binding_two)
        )
        first = read_case(reader, policy=policy, allowlist=allowlist, approval=approval)
        self.assertEqual(first.status, SIMULATED_READ_OK)
        self.assertEqual(first.node_id, battery_file)
        self.assertEqual(first.measurement.provenance, "synthetic")

        second_request = make_request(
            request_id="request-sim-2",
            device_id="other-device",
            source_id="other-1",
            device_kind="ac",
            source_kind="ac",
            interface_id="ac.online",
            metric="ac_online",
        )
        second = read_case(
            reader,
            request=second_request,
            policy=policy,
            allowlist=allowlist,
            approval=approval,
        )
        self.assertEqual(second.status, SIMULATED_READ_OK)
        self.assertEqual(second.node_id, other_file)
        self.assertEqual(second.measurement.value, 42.0)
        self.assertEqual(second.measurement.provenance, "synthetic")
        self.assertEqual(second.source_id, "other-1")
        self.assertEqual(second.device_id, "other-device")

    def test_malformed_content_never_promotes_to_valid_measurement(self):
        for content in (b"not-a-number", b"\xff\xfe", b"   ", b"NaN", b"1.0e3"):
            with self.subTest(content=content):
                case = build_case()
                case["vfs"].replace_file(case["file_id"], content)
                result = read_case(case["reader"])
                self.assertEqual(result.status, SIMULATED_READ_MALFORMED)
                self.assertFalse(result.success)
                self.assertIsNone(result.measurement)
                self.assertIsNone(result.session)
                self.assertEqual(result.content, b"")
                self.assertIn(
                    result.reason_codes[0],
                    {
                        "simulator.content_malformed",
                        "simulator.content_encoding_invalid",
                        "simulator.content_empty",
                    },
                )

        depth_case = build_case(limits=SimulatedReadLimits(max_parse_depth=2))
        depth_case["vfs"].replace_file(depth_case["file_id"], b"{{{")
        result = read_case(depth_case["reader"])
        self.assertEqual(result.status, SIMULATED_READ_RESOURCE_LIMIT)
        self.assertIn("simulator.parse_depth_exceeded", result.reason_codes)
        self.assertIsNone(result.measurement)

    def test_file_size_request_payload_and_reader_resource_limits(self):
        oversized_case = build_case(limits=SimulatedReadLimits(max_file_size=1))
        result = read_case(oversized_case["reader"])
        self.assertEqual(result.status, SIMULATED_READ_RESOURCE_LIMIT)
        self.assertIn("simulator.file_size_limit_exceeded", result.reason_codes)
        self.assertIsNone(result.measurement)

        payload_result = read_case(
            build_case()["reader"],
            request=make_request(requested_payload_bytes=1),
        )
        self.assertEqual(payload_result.status, SIMULATED_READ_RESOURCE_LIMIT)
        self.assertIn("simulator.request_payload_exceeded", payload_result.reason_codes)
        self.assertIsNone(payload_result.measurement)

        small_vfs = VirtualFilesystem(
            limits=VirtualFilesystemLimits(max_file_size=2)
        )
        with self.assertRaises(VirtualFilesystemLimitError):
            small_vfs.add_file(small_vfs.root_id, "too-big", b"12345")

        read_limit_case = build_case(
            limits=SimulatedReadLimits(max_reads_per_session=1)
        )
        first = read_case(read_limit_case["reader"])
        self.assertEqual(first.status, SIMULATED_READ_OK)
        second = read_case(read_limit_case["reader"])
        self.assertEqual(second.status, SIMULATED_READ_RESOURCE_LIMIT)
        self.assertIn("simulator.read_limit_exceeded", second.reason_codes)
        self.assertIsNone(second.measurement)

        total_limit_case = build_case(limits=SimulatedReadLimits(max_total_bytes=2))
        first = read_case(total_limit_case["reader"])
        self.assertEqual(first.status, SIMULATED_READ_OK)
        second = read_case(total_limit_case["reader"])
        self.assertEqual(second.status, SIMULATED_READ_RESOURCE_LIMIT)
        self.assertIn("simulator.total_bytes_limit_exceeded", second.reason_codes)

        node_limit_case = build_case(limits=SimulatedReadLimits(max_nodes=2))
        result = read_case(node_limit_case["reader"])
        self.assertEqual(result.status, SIMULATED_READ_RESOURCE_LIMIT)
        self.assertIn("simulator.node_limit_exceeded", result.reason_codes)

        depth_limit_case = build_case(limits=SimulatedReadLimits(max_directory_depth=2))
        result = read_case(depth_limit_case["reader"])
        self.assertEqual(result.status, SIMULATED_READ_RESOURCE_LIMIT)
        self.assertIn("simulator.path_depth_exceeded", result.reason_codes)

        metadata_binding = make_binding(metadata={"blob": "x" * 200})
        metadata_case = build_case(
            bindings=(metadata_binding,),
            limits=SimulatedReadLimits(max_metadata_size=20),
        )
        result = read_case(metadata_case["reader"])
        self.assertEqual(result.status, SIMULATED_READ_RESOURCE_LIMIT)
        self.assertIn("simulator.metadata_limit_exceeded", result.reason_codes)

        for invalid in (
            SimulatedReadLimits(max_nodes=0),
            SimulatedReadLimits(max_file_size=True),
            SimulatedReadLimits(max_reads_per_session=-1),
        ):
            with self.subTest(limits=invalid.to_dict()):
                with self.assertRaises(ValueError):
                    SimulatedAcquisitionReader(VirtualFilesystem(), limits=invalid)

    def test_fail_closed_invalid_objects_and_failure_result_invariants(self):
        case = build_case()
        reader = case["reader"]
        invalid_request = read_case(
            reader,
            request=make_request(requested_payload_bytes=-1),
        )
        self.assertEqual(invalid_request.status, SIMULATED_READ_DENIED)
        self.assertIn("request.invalid", invalid_request.reason_codes)
        self.assertIsNone(invalid_request.measurement)

        class ExplodingMapping(dict):
            def __iter__(self):
                raise RuntimeError("adversarial iterator")

        bad_object = reader.read(
            ExplodingMapping(),
            make_policy(),
            make_allowlist(),
            make_approval(),
        )
        self.assertEqual(bad_object.status, SIMULATED_READ_DENIED)
        self.assertFalse(bad_object.success)
        self.assertIsNone(bad_object.measurement)

        for name, result in (
            (
                "invalid_policy",
                read_case(reader, policy=make_policy(schema_version=9)),
            ),
            (
                "invalid_allowlist",
                read_case(reader, allowlist=make_allowlist(entries="bad")),
            ),
            (
                "invalid_approval",
                read_case(
                    reader,
                    approval=make_approval(status="approved", revoked=True),
                ),
            ),
        ):
            with self.subTest(case=name):
                self.assertEqual(result.status, SIMULATED_READ_DENIED)
                self.assertFalse(result.success)
                self.assertIsNone(result.measurement)
                self.assertIsNone(result.session)
                self.assertEqual(result.content, b"")

        failure_cases = []
        malformed_case = build_case()
        malformed_case["vfs"].replace_file(malformed_case["file_id"], b"garbage")
        failure_cases.append(read_case(malformed_case["reader"]))

        permission_case = build_case()
        permission_case["vfs"].set_permission(permission_case["file_id"], "denied")
        failure_cases.append(read_case(permission_case["reader"]))

        containment_case = build_case()
        containment_reader = SimulatedAcquisitionReader(
            containment_case["vfs"],
            source_bindings=(make_binding(virtual_path="/virtual/other/secret"),),
        )
        failure_cases.append(read_case(containment_reader))

        for result in failure_cases:
            self.assertFalse(result.success)
            self.assertIsNone(result.measurement)
            self.assertIsNone(result.session)
            self.assertTrue(result.simulated)
            self.assertTrue(result.offline_only)
            self.assertFalse(result.real_filesystem_access_performed)
            self.assertFalse(result.hardware_observed)
            self.assertFalse(result.hardware_validated)
            self.assertFalse(result.host_access_performed)
            self.assertFalse(result.trusted_host_observation)
            self.assertFalse(result.grants_hardware_access)
            self.assertTrue(result.read_only)
            self.assertTrue(result.advisory_only)
            self.assertFalse(result.execution_performed)
            self.assertNotIn("filesystem", result.metadata)


if __name__ == "__main__":
    unittest.main()
