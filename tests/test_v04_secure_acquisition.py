"""V0.4 offline secure filesystem acquisition contract tests."""

import ast
import dataclasses
import json
from pathlib import Path
import unittest

from batteryos.acquisition_security import (
    SECURE_REASON_CONTENT_CHANGED,
    SECURE_REASON_DESCRIPTOR_CLOSED,
    SECURE_REASON_DESCRIPTOR_MISMATCH,
    SECURE_REASON_IDENTITY_CHANGED,
    SECURE_REASON_INVALID_FLAGS,
    SECURE_REASON_NODE_MISSING,
    SECURE_REASON_NO_FOLLOW_REQUIRED,
    SECURE_REASON_OWNER_MISMATCH,
    SECURE_REASON_PATH_TRAVERSAL,
    SECURE_REASON_PERMISSION,
    SECURE_REASON_RACE,
    SECURE_REASON_RESOURCE_LIMIT,
    SECURE_REASON_SYMLINK,
    SECURE_STATUS_CANCELLED,
    SECURE_STATUS_DESCRIPTOR_CLOSED,
    SECURE_STATUS_DESCRIPTOR_IDENTITY_MISMATCH,
    SECURE_STATUS_INVALID_ARGUMENT,
    SECURE_STATUS_OK,
    SECURE_STATUS_PATH_TRAVERSAL_REJECTED,
    SECURE_STATUS_PERMISSION_DENIED,
    SECURE_STATUS_RACE_DETECTED,
    SECURE_STATUS_RESOURCE_LIMIT,
    SECURE_STATUS_STALE_DESCRIPTOR,
    SECURE_STATUS_SYMLINK_REJECTED,
    SecureAcquisitionLimits,
    SecureAcquisitionPolicy,
    SecureDescriptorResolver,
)
from batteryos.acquisition_simulator import VirtualFilesystem


def build_case(**resolver_kwargs):
    vfs = VirtualFilesystem(device_id="virtual-secure-device")
    battery = vfs.add_directory(vfs.root_id, "battery")
    file_id = vfs.add_file(battery, "capacity", "87\n")
    other = vfs.add_directory(vfs.root_id, "other")
    other_file = vfs.add_file(other, "secret", "42\n")
    policy = SecureAcquisitionPolicy(
        require_owner=True, expected_uid=0, expected_gid=0
    )
    resolver = SecureDescriptorResolver(vfs, policy=policy, **resolver_kwargs)
    root = resolver.open_root()
    return {
        "vfs": vfs,
        "battery": battery,
        "file_id": file_id,
        "other": other,
        "other_file": other_file,
        "resolver": resolver,
        "root": root,
    }


class SecureDescriptorContractTests(unittest.TestCase):
    def test_descriptor_relative_read_preserves_offline_invariants(self) -> None:
        case = build_case()
        resolver = case["resolver"]
        root = case["root"].descriptor
        directory = resolver.open_directory(root, "battery")
        self.assertTrue(directory.success)
        file_result = resolver.open_file(directory.descriptor, "capacity")
        self.assertTrue(file_result.success)
        descriptor = file_result.descriptor
        self.assertEqual(descriptor.target_identity.device_id, "virtual-secure-device")
        self.assertGreater(descriptor.target_identity.inode, 0)
        self.assertEqual(descriptor.relative_components, ("battery", "capacity"))
        self.assertIn("no_follow", descriptor.flags)

        read = resolver.read_descriptor(descriptor)

        self.assertEqual(read.status, SECURE_STATUS_OK)
        self.assertEqual(read.content, b"87\n")
        self.assertEqual(read.content_bytes, 3)
        self.assertTrue(read.simulated)
        self.assertTrue(read.offline_only)
        self.assertFalse(read.real_filesystem_access_performed)
        self.assertTrue(read.read_only)
        self.assertTrue(read.advisory_only)
        self.assertFalse(read.execution_performed)
        self.assertFalse(read.hardware_observed)
        self.assertFalse(read.host_access_performed)
        self.assertFalse(read.grants_hardware_access)
        payload = json.loads(json.dumps(read.to_dict(), sort_keys=True))
        self.assertEqual(payload["status"], SECURE_STATUS_OK)
        self.assertEqual(payload["descriptor"]["descriptor_id"], descriptor.descriptor_id)

    def test_path_traversal_and_absolute_paths_are_rejected(self) -> None:
        case = build_case()
        resolver = case["resolver"]
        root = case["root"].descriptor
        for path in (
            "../battery/capacity",
            "/virtual/battery/capacity",
            "battery/../other/secret",
            "battery/./capacity",
            "battery//capacity",
            "battery\\capacity",
            "~root/capacity",
            "battery/capa\x00city",
        ):
            with self.subTest(path=path):
                result = resolver.open_file(root, path)
                self.assertFalse(result.success)
                self.assertIn(
                    result.status,
                    {
                        SECURE_STATUS_PATH_TRAVERSAL_REJECTED,
                        SECURE_STATUS_INVALID_ARGUMENT,
                    },
                )
                self.assertIsNone(result.descriptor)
                self.assertEqual(result.content, b"")

        traversal = resolver.open_file(root, "battery/../other/secret")
        self.assertIn(SECURE_REASON_PATH_TRAVERSAL, traversal.reason_codes)

    def test_symlink_substitution_and_missing_no_follow_are_rejected(self) -> None:
        case = build_case()
        vfs = case["vfs"]
        resolver = case["resolver"]
        root = case["root"].descriptor
        vfs.add_symlink(case["battery"], "link", "/virtual/other/secret")
        link_result = resolver.open_file(root, "battery/link")
        self.assertEqual(link_result.status, SECURE_STATUS_SYMLINK_REJECTED)
        self.assertIn(SECURE_REASON_SYMLINK, link_result.reason_codes)
        self.assertIsNone(link_result.descriptor)

        no_follow_missing = resolver.open_file(
            root, "battery/capacity", flags=("cloexec",)
        )
        self.assertEqual(no_follow_missing.status, SECURE_STATUS_INVALID_ARGUMENT)
        self.assertIn(SECURE_REASON_NO_FOLLOW_REQUIRED, no_follow_missing.reason_codes)
        self.assertIn(SECURE_REASON_INVALID_FLAGS, resolver.open_file(
            root, "battery/capacity", flags=("no_follow", "follow_links")
        ).reason_codes)

        symlink_root = vfs.add_symlink(vfs.root_id, "linkedroot", "/virtual/other")
        self.assertIsNotNone(symlink_root)
        root_link_result = resolver.open_directory(root, "linkedroot")
        self.assertEqual(root_link_result.status, SECURE_STATUS_SYMLINK_REJECTED)

    def test_file_identity_change_and_concurrent_replacement_are_rejected(self) -> None:
        case = build_case()
        resolver = case["resolver"]
        root = case["root"].descriptor
        descriptor = resolver.open_file(root, "battery/capacity").descriptor

        node = case["vfs"].get_node(case["file_id"])
        node.inode += 1
        identity_result = resolver.read_descriptor(descriptor)
        self.assertEqual(identity_result.status, SECURE_STATUS_RACE_DETECTED)
        self.assertIn(SECURE_REASON_IDENTITY_CHANGED, identity_result.reason_codes)

        replacement_case = build_case()
        replacement_resolver = replacement_case["resolver"]
        replacement_root = replacement_case["root"].descriptor
        replacement_descriptor = replacement_resolver.open_file(
            replacement_root, "battery/capacity"
        ).descriptor
        replaced = replacement_resolver.read_descriptor(
            replacement_descriptor,
            race_hook=lambda fs: fs.replace_file(
                replacement_case["file_id"], b"99\n"
            ),
        )
        self.assertEqual(replaced.status, SECURE_STATUS_RACE_DETECTED)
        self.assertIn(SECURE_REASON_RACE, replaced.reason_codes)
        self.assertEqual(replaced.content, b"")

        removed_case = build_case()
        removed_descriptor = removed_case["resolver"].open_file(
            removed_case["root"].descriptor, "battery/capacity"
        ).descriptor
        direct_replacement = removed_case["resolver"].read_descriptor(
            removed_descriptor
        )
        self.assertEqual(direct_replacement.status, SECURE_STATUS_OK)
        removed_case["vfs"].replace_file(removed_case["file_id"], b"88\n")
        after_replace = removed_case["resolver"].read_descriptor(removed_descriptor)
        self.assertEqual(after_replace.status, SECURE_STATUS_STALE_DESCRIPTOR)
        self.assertIn(SECURE_REASON_NODE_MISSING, after_replace.reason_codes)

    def test_content_mutation_and_directory_replacement_are_detected(self) -> None:
        case = build_case()
        resolver = case["resolver"]
        descriptor = resolver.open_file(case["root"].descriptor, "battery/capacity").descriptor
        content_race = resolver.read_descriptor(
            descriptor,
            race_hook=lambda fs: setattr(
                fs.get_node(case["file_id"]), "content", b"99\n"
            ),
        )
        self.assertEqual(content_race.status, SECURE_STATUS_RACE_DETECTED)
        self.assertIn(SECURE_REASON_CONTENT_CHANGED, content_race.reason_codes)

        dir_case = build_case()
        dir_descriptor = dir_case["resolver"].open_file(
            dir_case["root"].descriptor, "battery/capacity"
        ).descriptor
        directory_race = dir_case["resolver"].read_descriptor(
            dir_descriptor,
            race_hook=lambda fs: fs.replace_directory(dir_case["battery"]),
        )
        self.assertEqual(directory_race.status, SECURE_STATUS_RACE_DETECTED)
        self.assertIn(SECURE_REASON_RACE, directory_race.reason_codes)

    def test_descriptor_identity_mismatch_and_close_semantics(self) -> None:
        case = build_case()
        resolver = case["resolver"]
        descriptor = resolver.open_file(case["root"].descriptor, "battery/capacity").descriptor
        forged = dataclasses.replace(
            descriptor,
            target_identity=dataclasses.replace(
                descriptor.target_identity, inode=descriptor.target_identity.inode + 100
            ),
        )
        forged_result = resolver.read_descriptor(forged)
        self.assertEqual(
            forged_result.status, SECURE_STATUS_DESCRIPTOR_IDENTITY_MISMATCH
        )
        self.assertIn(SECURE_REASON_DESCRIPTOR_MISMATCH, forged_result.reason_codes)

        self.assertEqual(resolver.close_descriptor(descriptor).status, SECURE_STATUS_OK)
        closed = resolver.read_descriptor(descriptor)
        self.assertEqual(closed.status, SECURE_STATUS_DESCRIPTOR_CLOSED)
        self.assertIn(SECURE_REASON_DESCRIPTOR_CLOSED, closed.reason_codes)
        again = resolver.close_descriptor(descriptor)
        self.assertEqual(again.status, SECURE_STATUS_OK)
        self.assertTrue(again.metadata["already_closed"])

    def test_ownership_mode_permission_and_permissions_denied(self) -> None:
        owner_case = build_case()
        vfs = owner_case["vfs"]
        wrong_owner = vfs.add_file(
            owner_case["battery"], "owned", "10\n", owner_uid=2000, owner_gid=2000
        )
        self.assertIsNotNone(wrong_owner)
        owner_result = owner_case["resolver"].open_file(
            owner_case["root"].descriptor, "battery/owned"
        )
        self.assertEqual(owner_result.status, SECURE_STATUS_PERMISSION_DENIED)
        self.assertIn(SECURE_REASON_OWNER_MISMATCH, owner_result.reason_codes)

        mode_case = build_case()
        mode_file = mode_case["vfs"].add_file(
            mode_case["battery"], "unreadable", "10\n", mode=0o000
        )
        self.assertIsNotNone(mode_file)
        mode_result = mode_case["resolver"].open_file(
            mode_case["root"].descriptor, "battery/unreadable"
        )
        self.assertEqual(mode_result.status, SECURE_STATUS_PERMISSION_DENIED)

        denied_case = build_case()
        denied_case["vfs"].set_permission(denied_case["file_id"], "denied")
        denied_result = denied_case["resolver"].open_file(
            denied_case["root"].descriptor, "battery/capacity"
        )
        self.assertEqual(denied_result.status, SECURE_STATUS_PERMISSION_DENIED)
        self.assertIn(SECURE_REASON_PERMISSION, denied_result.reason_codes)

    def test_resource_limits_cancellation_and_failure_isolation(self) -> None:
        small = build_case(limits=SecureAcquisitionLimits(max_file_bytes=1))
        small_result = small["resolver"].open_file(
            small["root"].descriptor, "battery/capacity"
        )
        self.assertEqual(small_result.status, SECURE_STATUS_RESOURCE_LIMIT)
        self.assertIn(SECURE_REASON_RESOURCE_LIMIT, small_result.reason_codes)

        depth = build_case(limits=SecureAcquisitionLimits(max_components=1))
        depth_result = depth["resolver"].open_file(
            depth["root"].descriptor, "battery/capacity"
        )
        self.assertEqual(depth_result.status, SECURE_STATUS_RESOURCE_LIMIT)

        open_limit = build_case(limits=SecureAcquisitionLimits(max_descriptor_opens=1))
        self.assertEqual(open_limit["root"].status, SECURE_STATUS_OK)
        limit_result = open_limit["resolver"].open_file(
            open_limit["root"].descriptor, "battery/capacity"
        )
        self.assertEqual(limit_result.status, SECURE_STATUS_RESOURCE_LIMIT)

        total_case = build_case(limits=SecureAcquisitionLimits(max_total_bytes=3))
        descriptor = total_case["resolver"].open_file(
            total_case["root"].descriptor, "battery/capacity"
        ).descriptor
        first = total_case["resolver"].read_descriptor(descriptor)
        self.assertEqual(first.status, SECURE_STATUS_OK)
        second = total_case["resolver"].read_descriptor(descriptor)
        self.assertEqual(second.status, SECURE_STATUS_RESOURCE_LIMIT)

        cancel_open = build_case()
        self.assertEqual(
            cancel_open["resolver"].open_root(cancellation_requested=True).status,
            SECURE_STATUS_CANCELLED,
        )
        cancel_read = cancel_open["resolver"].read_descriptor(
            cancel_open["resolver"].open_file(
                cancel_open["root"].descriptor, "battery/capacity"
            ).descriptor,
            cancellation_requested=True,
        )
        self.assertEqual(cancel_read.status, SECURE_STATUS_CANCELLED)

        isolation = build_case()
        bad = isolation["resolver"].open_file(isolation["root"].descriptor, "../bad")
        self.assertFalse(bad.success)
        good = isolation["resolver"].open_file(
            isolation["root"].descriptor, "battery/capacity"
        )
        self.assertTrue(good.success)
        self.assertEqual(isolation["resolver"].read_descriptor(good.descriptor).content, b"87\n")

    def test_pure_python_contract_has_no_real_filesystem_io(self) -> None:
        root = Path(__file__).resolve().parents[1] / "src/batteryos/acquisition_security"
        for path in sorted(root.glob("*.py")):
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names = [alias.name for alias in node.names]
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names = [node.module]
                else:
                    names = []
                for name in names:
                    self.assertNotIn(
                        name.split(".")[0],
                        {"os", "pathlib", "subprocess", "socket", "shutil", "ctypes"},
                        f"{path.name} imports {name}",
                    )
                if isinstance(node, ast.Call):
                    func = node.func
                    if isinstance(func, ast.Name) and func.id in {"open", "eval", "exec"}:
                        self.fail(f"{path.name}:{node.lineno} calls {func.id}")


if __name__ == "__main__":
    unittest.main()
