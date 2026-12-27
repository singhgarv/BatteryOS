# R3.3 Simulated Acquisition Reader and Filesystem Threat Controls

> R3.3 is a **fixture-only, in-memory simulator**. It creates virtual directories, files and symbolic links as Python data structures and exercises policy-gated read/containment/race/error logic without opening, reading, writing, resolving or inspecting any real filesystem path. It does not access `/sys`, `/proc`, `/dev`, `/run`, USB, devices, hardware or host telemetry, and it does not implement production filesystem primitives.

## 1. Scope and package architecture

The implementation lives in `src/batteryos/acquisition_simulator/` and integrates only with R3.1 acquisition contracts and R3.2 policy/approval evaluation.

| File | Responsibility |
| --- | --- |
| `virtual_fs.py` | Pure in-memory tree of directory, regular-file and symbolic-link nodes; stable node handles/generations; parent-child containment; simulated permissions, replacement/removal and mutation APIs. |
| `sim_models.py` | Immutable `SimulatedSourceBinding`, `SimulatedReadLimits`, `SimulatedReadResult` and status constants with fixed simulated/trust invariants. |
| `sim_reader.py` | Deterministic policy-gated simulated reader: R3.2 evaluation, binding identity checks, virtual-path interpretation, containment/no-follow checks, stable-handle and race checks, resource bounds, bounded parsing and R3.1 synthetic measurement/session construction. |
| `serialization.py` | Deterministic strict JSON output for simulated read results (`simulated_result_to_json`). |
| `__init__.py` | Public exports. |

The package is registered in `pyproject.toml`. It has no `os`, `pathlib`, `open`, descriptor, subprocess, network, device or hardware dependencies.

## 2. Virtual filesystem model

`VirtualFilesystem` represents a synthetic `"/virtual"` root and descendants entirely in memory:

- **Node kinds:** `directory`, `file`, and `symlink`. `VirtualNode` records `node_id`, kind, name, parent ID, generation, children map, bounded synthetic bytes content, permissions (`"read"` or `"denied"`), symlink target text and removal state.
- **Virtual identifiers:** all paths begin with `"/virtual"` and are only interpreted by simulated parent/child relationships. `resolve_virtual_path()` rejects relative paths, absolute escapes (for example `/etc/passwd`), traversal (`..`, `.`, `~`), empty segments, excessive depth and any symlink component. It never calls an OS path or filesystem API.
- **Stable identity and generations:** every node has an opaque `node_id`; `handle(node_id)` returns `VirtualNodeHandle(node_id, generation)`. File/directory replacement creates a new node identity at the same virtual path and marks the old node (and its subtree) removed; handles for the old node are stale and `handle_is_current()` returns false. Every mutation increments the filesystem generation.
- **Containment:** `is_within(node_id, root_id)` walks simulated parent links; normal path resolution is not trusted for containment, and the reader independently verifies parent-chain containment.
- **Simulated mutations:** `add_*`, `replace_file`, `replace_directory`, `remove_node`, `set_permission`, and synthetic path/identity helpers. No mutation touches a real file.
- **Resource bounds:** node count, directory depth and file size are checked while mutating (`VirtualFilesystemLimitError` for oversized node trees/files); the reader enforces additional read limits.

Virtual content is bounded synthetic bytes or text. Content is never loaded from a host path.

## 3. Secure reader pipeline

`SimulatedAcquisitionReader.read(request, policy, allowlist, approval=None, *, evaluated_at=None, session_id=None)` executes in a fixed fail-closed order:

1. **Policy/approval evaluation:** call R3.2 `evaluate_acquisition_request()` before any virtual path resolution. A non-allowed decision (invalid request, policy/allowlist mismatch, scope/limit failure, approval required, pending, denied, expired, revoked or scope mismatch) returns a denied simulated result with the R3.2 decision and reason codes.
2. **Simulated source binding:** require an explicit `SimulatedSourceBinding` matching request device, source, interface, metric, device/source kind and expected format/unit. Missing interface/metric returns `unknown_interface`; source/device mismatch or ambiguous binding returns `denied`; conflicting source/device mappings or duplicate bindings fail closed before reading.
3. **Virtual path interpretation:** resolve the bound `source_root` and `virtual_path` only inside the simulated tree. Invalid/escaped/traversal paths return `invalid_virtual_path`; any symlink component returns `symlink_rejected`.
4. **Containment and node checks:** verify the source root is a directory, the target is a regular file, parent-chain containment holds, and no simulated permission on the node path is denied. Unexpected kinds return `unexpected_node_type`; denied permissions return `permission_denied`.
5. **Stable handles and race check:** capture root/target handles, filesystem generation and content bytes before the deterministic race hook. After the hook, verify node identity/removal, generation equality, filesystem generation, node types, containment, permissions and content equality.
6. **Resource and content checks:** enforce per-file, per-request payload, total-byte, read-count, metadata and parse-depth limits before parsing/returning content.
7. **Bounded parse:** strict UTF-8 and plain-decimal/integer/boolean/status/text parsing; malformed, non-finite, exponent-form, empty or invalid UTF-8 content fails without a measurement.
8. **R3.1 synthetic construction:** on success only, construct an `AcquisitionMeasurement` with `provenance="synthetic"`, and a synthetic `AcquisitionSession` (`capture_origin="synthetic"`, status `partial`) that is validated through R3.1 `validate_acquisition_session()`. Failed reads return no measurement or session.

Policy/allowlist/approval validation always occurs before accessing the virtual filesystem, so denied requests never reach simulated nodes.

## 4. Containment, identity and symbolic-link rules

- **Containment is node-based, not lexical-only:** after resolving both virtual paths, the reader checks `is_within(target_id, root_id)` over simulated parent relationships. A target that resolves inside `/virtual` but outside the bound `source_root` returns `containment_failure`.
- **Explicit binding identity:** one binding must match the validated request's device, source, interface and metric. A reader with conflicting source↔device mappings or duplicate binding keys returns `denied` with `simulator.source_identity_conflict`/`simulator.binding_conflict` rather than selecting arbitrarily.
- **No stale-path trust:** the reader captures stable root/target handles and the filesystem generation; after the deterministic hook it revalidates node identity, generation, containment, type, permission and content rather than re-trusting the earlier path check.
- **No-follow symbolic links:** any symlink component in the root or target path is rejected with `symlink_rejected` (`simulator.symlink_traversal`). This rejects symlink escape, nested links, cyclic links, root symlinks and even an in-root link to an allowed-looking target. The simulator does not follow links, so cycles cannot recurse; `max_symlink_traversal` is a bounded configuration limit and traversal attempts are refused immediately.
- **In-memory only:** virtual paths are strings interpreted solely by the simulator and are never passed to `open`, `os`, `pathlib`, descriptor APIs or host filesystem code.

## 5. Deterministic race-condition simulation

Race conditions are modeled as explicit deterministic state changes, not real concurrency:

- Supply `race_hooks={request_id: hook}` to `SimulatedAcquisitionReader` or call `register_race_hook(request_id, hook)`. The hook receives the `VirtualFilesystem` after the reader has validated policy, bindings, paths, containment, handles and initial content, and immediately before reading.
- Hooks may replace files, replace directories, remove nodes, mutate content or permissions. The reader then rechecks:
  - removed target/root → `stale_node` with `simulator.node_removed` / `simulator.source_root_removed`;
  - replaced file/directory → `race_detected` with `simulator.target_replaced` / `simulator.directory_replaced`;
  - stale generation/handle/filesystem generation or in-place content mutation → `race_detected` (`simulator.handle_stale`, `simulator.filesystem_generation_changed`, `simulator.content_changed`);
  - permission revocation or type/containment changes → the corresponding permission/type/containment failure;
  - hook exception → `race_detected` (`simulator.race_hook_error`).
- Stable `VirtualNodeHandle` values and `handle_is_current()` expose stale handles deterministically; replaced nodes get a new `node_id` and old handles remain stale. No threading or real race exploitation is used.

## 6. Resource bounds

| Bound | Location | Default / behavior |
| --- | --- | --- |
| Virtual node count | `VirtualFilesystemLimits.max_nodes` / `SimulatedReadLimits.max_nodes` | 1024; mutation rejects `VirtualFilesystemLimitError`; reader rejects over-limit trees before reading. |
| Directory/path depth | `max_directory_depth` | 64; virtual path/depth rejection before traversal. |
| Symlink traversal | `max_symlink_traversal` | 16; any symlink component is refused immediately (no-follow), bounding traversal attempts. |
| File size | `max_file_size` | 4096 bytes; `add_file`/replacement/read enforce and reject before parsing. |
| Reads per reader/session | `max_reads_per_session` | 64; subsequent reads return `resource_limit_exceeded`. |
| Total returned bytes | `max_total_bytes` | 16384; checked before read/return. |
| Metadata size | `max_metadata_size` | 4096; binding metadata and bounded result metadata checked before processing. |
| Parse depth | `max_parse_depth` | 16; nested brace/bracket content over limit returns `resource_limit_exceeded` before value coercion. |
| Requested payload | R3.2 `requested_payload_bytes` | Checked against actual virtual file content; oversized content is rejected. |

`SimulatedReadLimits` requires positive integer bounds; invalid configurations fail at construction. All traversals/parses use iterative bounded loops without unbounded recursion or allocation.

## 7. Policy, approval and result integration

- Every read first calls `batteryos.acquisition_policy.evaluator.evaluate_acquisition_request()` and attaches the immutable R3.2 `AcquisitionPolicyDecision` to the result. Policy/allowlist/approval denials (including invalid, expired, revoked, pending, missing approval, scope mismatches, limit violations and policy/allowlist mismatch) return `denied` with the original R3.2 reason codes and no measurement.
- Successful reads create only synthetic R3.1 objects:
  - `AcquisitionMeasurement(provenance="synthetic", status="valid", metadata={"simulated": True, "origin": "in_memory_virtual_filesystem"})`;
  - `AcquisitionSession(capture_origin="synthetic", status="partial", ...)` with source/device references and validated through R3.1 `validate_acquisition_session()`.
- Failed, incomplete, malformed, denied or raced reads never produce a measurement, session, or valid synthetic value.
- `SimulatedReadResult` is immutable, has `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False`, `grants_hardware_access=False`, and preserves all seven invariants: `hardware_observed=False`, `hardware_validated=False`, `host_access_performed=False`, `trusted_host_observation=False`, `read_only=True`, `advisory_only=True`, `execution_performed=False`. Nested metadata is frozen and defensive `to_dict()` output is deterministic JSON-serializable.

## 8. Result classifications

| `status` | Meaning |
| --- | --- |
| `ok` | Simulated read succeeded; synthetic measurement/session attached. |
| `denied` | R3.2 policy/approval denial, invalid request/policy/allowlist/approval, binding identity conflict or policy scope failure. |
| `invalid_virtual_path` | Virtual path malformed, relative, traversal, absolute escape, missing or invalid root/target path. |
| `containment_failure` | Target node is not a descendant of the bound virtual source root. |
| `symlink_rejected` | Any symlink component in root/target path (escape, nested, cyclic, root link). |
| `stale_node` | Root/target removed or stale handle/node identity. |
| `race_detected` | Simulated replacement, directory replacement, generation/content change or hook failure. |
| `permission_denied` | Simulated node or ancestor permission is `denied`. |
| `malformed_content` | Empty/invalid UTF-8, malformed numeric/boolean/status, unsupported format or invalid R3.1 synthetic contract construction. |
| `resource_limit_exceeded` | Node/depth/file/read/total-bytes/metadata/parse-depth/request-payload limit exceeded. |
| `unknown_interface` | No simulator binding for the requested interface/metric. |
| `unexpected_node_type` | Target is a directory/symlink/non-regular node or source root is not a directory. |

Results also include `reason_codes`, `issues`, request/policy/approval identifiers, `node_id`, node/filesystem generations, bounded `content` and `metadata` with an explicit simulation limitation note.

## 9. Threat coverage

`tests/test_acquisition_simulator.py` models and tests:

- Virtual absolute-path escape, relative paths, `..` parent traversal, empty/dot/tilde segments and invalid source roots.
- Symlink escape, nested symlinks, cyclic symlinks, root symlink and conservative no-follow rejection.
- Target outside the bound source root (node-relationship containment failure).
- File replacement and directory replacement between validation and read; in-place content mutation; deterministic hook failure.
- File/root removal and stale stable node handles.
- Unexpected node types (directory target/source root, symlink, non-regular).
- Simulated file/root/ancestor permission-denied conditions.
- Oversized synthetic files, request-payload overflow, reader node/read/total-byte/metadata/path-depth/parse-depth limits and virtual filesystem mutation limits.
- Malformed content (invalid UTF-8, empty, non-finite/unsupported numeric/exponent forms) with no measurement promotion.
- Unknown interfaces/metrics, missing/conflicting source bindings, conflicting source↔device identity and multiple devices/sources.
- R3.2 policy/allowlist mismatches, approval scope mismatches, missing/pending/expired/revoked approvals, policy expiry and all denial reason propagation.
- Adversarial malformed mappings, invalid policy/allowlist/approval objects, determinism, result serialization, immutability and all seven safety invariants.

## 10. Trust limitations and why simulation is not production security

Simulated security does not prove production filesystem security.

- The simulator is an **executable threat-model fixture**, not a real filesystem reader. Virtual paths, node IDs, handles, permissions, generations and symlinks are synthetic Python data; they do not model kernel VFS semantics, descriptor lifetime, mount boundaries, bind mounts, filesystem-specific behavior or actual OS permissions.
- R3.3 cannot prove that a future real reader is safe. A real implementation must independently satisfy R3.3's control objectives using reviewed OS primitives (descriptor-relative walks/open-no-follow, opened-descriptor type/containment checks, race handling, bounded reads) and adversarial simulated-filesystem tests on supported kernels.
- No trusted host observation, hardware observation, hardware validation or real filesystem access is claimed. `SimulatedReadResult` explicitly carries `simulated=True`, `offline_only=True`, `real_filesystem_access_performed=False`, `grants_hardware_access=False` and fixed safety flags.
- A valid policy/approval/source binding or successful simulated read does not prove device existence, physical accessibility, source authenticity or production filesystem containment. R3.5 attestation remains deferred.
- No source root, virtual path, permission or generation check may be reused as a live security control without Gate C security review and independent hardware/security validation.

## 11. Deferred functionality

R3.3 deliberately does **not** implement:

- Real filesystem primitives, OS path resolution, symlink/TOCTOU enforcement, descriptor-relative open/stat/read, canonical containment, mount/device handling or permission changes.
- Linux acquisition adapters, USB/device discovery or transport support.
- R3.4 actual acquisition session execution/daemon integration; the simulated reader is fixture-only and does not start live acquisition.
- R3.5 attestation/trusted host provenance.
- R3.6 bridge integration into R2.4/R1 reporting.
- OS permissions, privileged operations, power-control, networking, subprocesses or system control.

## 12. Verification

- Focused R3.3 tests (`test_acquisition_simulator`): **12 tests, OK**, genuine process exit **0**.
- R3.1 acquisition contract tests: **15 tests, OK**, exit **0**.
- R3.2 policy tests: **11 tests, OK**, exit **0**.
- R2 regression tests: **132 tests, OK**, exit **0**.
- Full unittest suite: **559 tests, OK (1 skipped on Windows)**, genuine process exit **0**.
- `py_compile`, `git diff --check`, static safety audit (no forbidden filesystem/device/network/subprocess/control imports or calls; no R2 source changes) and documentation consistency: exit **0**.

No real filesystem, host, USB, device, hardware, privileged, network, subprocess, power-management or system-control access occurred.
