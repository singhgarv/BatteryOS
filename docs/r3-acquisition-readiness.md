# BatteryOS R3.0 — Live Acquisition Readiness and Safety Architecture

## 1. Status, Scope, and Authority

**Milestone:** R3.0 — live acquisition readiness and safety architecture.

**Status:** Design and documentation only. This milestone authorizes no live
acquisition, no host access, no USB access, no hardware access, no filesystem
collection, and no implementation of the proposed R3 acquisition path.

**Objective:** define a safety-bounded architecture for future BatteryOS Linux
acquisition using the completed R2.0–R2.7 fixture-only architecture as its
foundation. The design reuses R2 validation, canonical evaluation, provenance,
trust-aware analysis, reporting, and CLI boundaries rather than replacing them.

**Absolute restrictions for this milestone:** no live Linux host access; no USB
device access; no hardware access; no `/sys`, `/proc`, `/dev`, `/run`, or
`/var/run` access; no mounting, partitioning, or internal SSD access; no
subprocess, privileged command, network, or system change; no power-management
control; no actual acquisition implementation; no new dependencies; and no R2
behavior regression. No reset, revert, rebase, stash, amend, or force-push.

**Not implemented:** no discovery implementation, no live reader, no hardware
probe, no device enumeration, no session daemon, no trusted producer
attestation, no hardware validation, no execution adapter, and no R3.1+ code.
Future implementation requires separate authorization and review gates.

## 2. Existing Foundation and Reuse Boundary

The completed R2 architecture already provides production-quality software
boundaries that R3 must reuse rather than duplicate:

| Existing R2 capability | What is available now | R3 reuse rule |
| --- | --- | --- |
| R2.1 capture contract | Strict schema validation, immutable `CaptureBundle`/source/record models, issue structure, provenance aggregation, strict JSON, fixture CLI | Future acquisition emits the same validated capture vocabulary or a new reviewed schema version; no silent field drift |
| R2.1 Phase 2 adapter | USB-only eligibility/normalization and fixture adapter | Preserved unchanged for USB fixtures; future platform/ACPI profiles require separate policy versioning rather than relabeling |
| R2.5 canonical evaluation | Transport-neutral canonical field/unit/range handling and `transport_support="not_claimed"` | Reused for canonical normalization of future acquired records; never treated as proof of transport support |
| R2.3 provenance trust | Recursive external-claim scanning, forbidden-claim rejection, unverified `kernel_reported` quarantine, trust summaries | Every future host-mediated value enters through a trusted producer boundary; ordinary metadata cannot grant trusted host observation |
| R2.4 trust-aware APIs | Immutable `AnalysisTrustState`, sanitized baseline/intelligence/policy wrappers, output guards | Future reporting must use trust-aware APIs and explicit limitations; legacy lower-level APIs remain compatibility-only |
| R2.6 boundary hardening | Deep read-only result containers, nested claim detection, protected fixture CLI paths | Reused; lexical path guards are not filesystem security for a future live reader |
| R2.7 closure | Audited fixture-only R2 architecture, 521-test baseline, documented deferred work | R3 builds additively on this baseline without claiming live or hardware validation |

Existing Phase 4 acquisition code (`batteryos.telemetry.linux_acquisition`)
contains valuable explicit configuration, mapping, conversion, timestamp,
provenance, and bounded-reader concepts, but its live paths are disabled by
default and it is not a production host connector. Its `realpath`/`stat`/`open`
sequence must not be treated as complete TOCTOU or symlink security for a live
deployment. R3 reuse must be reviewed file-by-file; legacy `sensors/`,
`thermal/`, `settings/`, `boot/`, `power/`, `shell/`, and daemon collectors are
explicitly excluded and must not be imported as fallback paths.

## 3. Capability Classification

The following markers are used throughout this document:

- **Existing fixture-only:** already implemented and tested using synthetic
  inputs or temporary fixture files; performs no live host access.
- **Proposed:** future architecture defined here; not implemented.
- **Future implementation required:** requires reviewed code, tests, and
  authorization before use.
- **Explicit user approval required:** prohibited by default; requires a
  separately recorded approval/session reference and applicable safety gate.

No proposed capability is authorized by this document.

## 4. Proposed Acquisition Architecture

```text
Explicit operator-approved session manifest (device IDs, allowed roots/attributes,
source roles, freshness policy, approval reference)
        |
        v
Discovery / identity confirmation (POLICY-GATED, ISOLATED)
  - read-only allowlisted discovery descriptor or explicit operator binding
  - no enumeration fallback, no USB relabeling, no legacy collector
        |
        v
Session-bound read plan (immutable)
  - selected device/source IDs and relationships
  - allowlisted relative attribute names and declared units
  - bounded cadence/count; one snapshot per approved call
        |
        v
Secure read-only acquisition primitive (FUTURE IMPLEMENTATION)
  - descriptor-based, containment-checked, no-follow reads
  - regular-file/bounded-size/encoding checks; no writes/subprocess/network
        |
        v
Canonical capture assembly
  - raw text/values preserved, field states, issues, source/session identity
  - timestamps + freshness assessment; conflicts and removals explicit
        |
        v
R2.1 capture validation (or reviewed v2 schema) -> R2.5 canonical evaluation
        |
        v
R2.3/R2.4 trust-aware reporting (trusted host observation remains FALSE
until separately reviewed attestation exists)
```

### 4.1 Linux battery device discovery

**Proposed / future implementation required / explicit user approval required.**

- Production discovery must be an isolated, read-only, policy-gated mechanism,
  not a free-form directory scan. It may only inspect an explicitly approved
  discovery root or an explicit operator-provided binding set.
- Discovery output is a candidate descriptor (opaque device ID, observed type,
  transport label, source-root hint, attributes present, descriptor version).
  It never auto-selects a battery, infers compatibility, or changes transport
  labels to pass Phase 2.
- No recursive globbing, hidden device probing, generic `power_supply`/thermal
  crawling, USB descriptor guessing, or legacy `TelemetryCollector` fallback is
  allowed.
- Discovery requires an explicit approval session reference. Without approval,
  discovery returns a structured `acquisition.discovery_blocked` result and no
  device data.

### 4.2 Explicit device identification and selection

**Proposed / future implementation required.**

- The operator must select a stable opaque `device_id`/`source_id` and binding;
  multiple candidates are never ordered, merged, or auto-selected.
- Selection records the observed descriptor, policy/session ID, transport label,
  device kind, and relationship (primary battery, auxiliary AC, thermal zone,
  or unsupported metadata). The label is preserved verbatim, never rewritten.
- An explicit selection conflict (duplicate ID, ambiguous candidate, mismatched
  descriptor/root binding) produces an error/deferred result; no fallback
  device is tried.
- Identification is descriptive metadata only and never proves hardware
  compatibility or trusted observation.

### 4.3 Read-only telemetry acquisition

**Proposed / future implementation required / explicit user approval required.**

- Acquisition is one bounded snapshot per approved call, with no background
  daemon, polling loop, retry-as-root, or system-state change in the initial
  production design. A caller may explicitly schedule additional approved calls.
- Reads use only declared attributes, bounded size/depth/count, strict encoding,
  and read-only semantics. No write, ioctl, control, network, subprocess,
  legacy reader, or device-node access is permitted.
- Missing, permission-denied, malformed, oversized, changed, and removed files
  become structured issues and explicit unavailable/invalid states; they never
  become zero values or inferred defaults.
- A read plan is immutable after approval and is bound to the session, source
  identity, and allowlist/policy generation.

### 4.4 Allowlisted telemetry interfaces

**Proposed / future implementation required.**

Initial production allowlist candidates are limited to explicitly named,
read-only files under approved source roots. The allowlist is a versioned
contract, not a directory grant:

- Battery fields may include `capacity`, `energy_now`, `energy_full`,
  `energy_design`, `voltage_now`, `current_now`, `power_now`, `temp`/`temp1`,
  `status`, and `present`/`type` descriptor checks, each with an explicit
  allowed relative name, expected kind, unit, and parser.
- AC state may include an explicitly bound `online` attribute; it must not be
  inferred from charging state. Thermal/backlight/CPU fields remain deferred
  until their mappings and privacy/allowlist review are approved.
- Identity/uevent/serial/network/process/cooling/policy/write-capable files are
  excluded by default. `actual_brightness` may be considered only in a later
  reviewed mapping; `brightness` is never read.
- Any file outside the selected source's allowlisted names is rejected before
  open. No directory enumeration is added to the read primitive itself.

### 4.5 Field/unit normalization

**Existing fixture-only foundations:** R2.1 mappings, R2.5 canonical evaluator,
and Phase 4 declared `FieldMapping`/conversion primitives.

**Proposed:** carry declared source unit, target unit, divisor, absolute flag,
raw text/value, conversion method, and source attribute path into canonical
records. Unknown units or ambiguous driver conventions are rejected/deferred;
no magnitude heuristics, coercion of numeric strings, boolean-as-number, or
guessing occurs. Canonical fields remain the R2.5 field vocabulary; charge-only
fields remain supplementary metadata until a reviewed derivation policy exists.

### 4.6 Sampling and freshness validation

**Proposed / future implementation required.**

- Each capture snapshot carries a session timestamp from an explicit,
  injectable clock provider; no implicit wall-clock fallback in pure analysis
  layers. Captures record expected interval, observation window, and monotonic
  sequence where available.
- Freshness is a separate assessment from structural validity: sample age,
  interval, stale/missing/cadence-gap, and interrupted-session outcomes are
  explicit issues. Pure reporting remains deterministic and does not consult
  the host clock.
- The initial policy uses explicit max-age/grace values supplied by the
  approved session; old or unverifiable readings become stale/unavailable and
  cannot satisfy kernel-only safety gates. No freshness policy is enabled by
  default.

### 4.7 Missing, unavailable, malformed and partial readings

**Existing fixture-only foundations:** R2.1 record/issue/source status rules and
R2.5 partial/unavailable/invalid handling; Phase 2 valid/unavailable/invalid
field states.

**Proposed:** preserve every field as `valid`, `unavailable`, or `invalid` with
structured issues and raw bounded context. Missing files, empty text, permission
denials, malformed text, out-of-range values, unavailable driver values, and
partial/interrupted snapshots remain explicit. No zero filling, no fabricated
defaults, no silent conversion of invalid to unavailable, and no dropping of a
partially readable source. A capture with no usable battery fields is
unavailable/invalid evidence; it is not promoted to complete analysis.

### 4.8 Source and measurement provenance

**Existing R2.3/R2.4/R2.5 foundations:** external-claim scanning, trust state,
canonical provenance fields, and non-promotion rules.

**Proposed:** future acquisition distinguishes (a) recorded session/read
evidence, (b) source binding, (c) record/field provenance, (d) derivation/
estimation, and (e) untrusted caller/external metadata. Raw values preserve
their original class and conversion metadata. Eventual trusted host observation
requires a separately reviewed, sealed producer attestation; external metadata or
caller booleans cannot mint it. Until that design exists, all outputs keep
`trusted_host_observation=False` and cannot satisfy kernel-only safety gates.

### 4.9 Capture sessions and source identity

**Proposed / future implementation required.**

- A capture session is immutable and identified by an opaque session ID tied to
  an explicit approval reference, policy/allowlist version, device bindings,
  timestamp policy, and software/parser versions.
- Source identity uses opaque source/device IDs and observed descriptors; raw
  absolute host roots and serial/identity strings must not leak into portable
  records or reports. Redaction is a required R3 schema/implementation concern.
- Each snapshot records session start/end or interruption state, sequence,
  source status, and whether values were observed, derived, unavailable, or
  invalid. Replay/fixture data keeps a distinct current origin; replay is never
  current host observation.
- Session and source IDs are identifiers, not authentication. A session is not
  trusted merely because a string is supplied.

### 4.10 Trust-aware reporting through R2.4

**Existing foundation:** R2.4 trust-aware baseline/comparison/intelligence/
policy APIs and R1 reporting pipeline; all R2 outputs keep trust boundaries.

**Proposed:** future live capture output must pass through a reviewed adapter
into R2.1/R2.5 canonical capture models and R2.4 trust-aware reporting. The
adapter must preserve session/freshness/issue/source metadata and never call
legacy metadata-trusting Phase 3/5/6 APIs as a fallback. R1 report schema wording
and fields for live-versus-fixture origin/access/freshness require a separately
versioned schema change; R2.7 closure documents the current schema-v1 limits.

### 4.11 Error handling and safe degradation

**Proposed:** acquisition returns deterministic structured outcomes and stops at
the first unsafe/policy boundary. Permission failure, missing interface,
unexpected path, changed file, stale reading, partial source, or device removal
degrades to explicit issues/unavailable/partial/deferred status, never privilege
escalation, retry-as-root, alternate device/path fallback, or legacy read. An
unexpected exception at an approved boundary becomes a structured error with no
traceback and no fabricated telemetry. Safe defaults are deny/stop, not continue
with unapproved sources.

### 4.12 Multiple batteries and multiple telemetry sources

**Proposed / future implementation required:**

- Multiple battery candidates require explicit primary selection; no averaging,
  concatenation, or automatic ordering. Auxiliary AC/thermal sources remain
  distinct and are never merged into battery measurements.
- Relationships (battery↔AC, battery↔thermal zone) must be explicit and
  versioned. Conflicts between sources produce conflict/deferred outcomes, not
  majority voting or implicit precedence.
- If more than one source is available and no explicit selection exists, the
  capture is ambiguous/deferred. Existing R2.1 multiple-battery and mixed-device
  metadata behavior remains the regression baseline.

## 5. Security and Safety Design

### 5.1 Threat model

**Lexical path validation is not filesystem security.** Rejecting `..`, absolute
paths, or protected prefixes is useful input hygiene but cannot prevent
symlink replacement, bind/replace races, device changes, or an unexpected root.
A future live reader must use reviewed descriptor/containment primitives,
explicit allowlists, and adversarial simulated-filesystem tests. The threat
model below is normative for future implementation; none of it is implemented in
R3.0.

| Threat | Failure mode | Required mitigation | Residual risk / gate |
| --- | --- | --- | --- |
| Incorrect device identification | Wrong battery/source selected; device label misleading | Opaque IDs, explicit operator selection, observed descriptor/type checks, no auto-select/fallback, ambiguity deferred | Descriptor can still be stale or misleading; independent hardware validation required |
| Unexpected device paths | A path points outside approved root or at an unapproved interface | Policy-bound root and allowlist; reject non-allowlisted names; resolve/verify containment; no directory fallback | Root misconfiguration remains possible; approval and review required |
| Symlink and path traversal | Symlink/relative components escape root or switch target | Reject traversal segments; future fd-relative/descriptor walk; no-follow flags; verified final descriptor containment; no lexical-only claim | Kernel/filesystem semantics vary; Stage C/D security review required |
| TOCTOU races | Path changes between validation/stat/open | Open first, verify opened descriptor/root containment and regular-file metadata from same fd under policy; no-follow; openat2-like reviewed primitive or equivalent; reject changes | Full race freedom depends on OS/kernel support; residual risk documented and tested |
| Malformed kernel-provided data | Garbage, huge, non-finite, invalid encoding/text | Bounded strict UTF-8 reads; plain-decimal/non-finite checks; range validation; preserve invalid/unavailable; no coercion | Driver-specific conventions may need reviewed mappings; no guessing |
| Stale readings | Old values presented as current | Explicit session clock, age/max-age/grace policy, freshness states and issues; deterministic reporting uses supplied time only | Clock source can be wrong/adversarial; treat stale/unverifiable as limited |
| Conflicting telemetry sources | Battery/AC/thermal values disagree | Explicit primary/source relationships; conflict issues and deferred outcome; never majority-vote/merge | Relationship model must be versioned; multi-source policy requires review |
| Device removal during sampling | Partial/truncated snapshot or disappearance | Recheck opened source/snapshot identity; explicit missing/removed/interrupted issues; keep prior values unavailable; stop safely | Removal timing cannot be fully eliminated; partial capture must remain explicit |
| Permission failures | EACCES/EPERM on stat/read | Structured unreadable issue, field unavailable, no root retry/escalation, preserve other allowlisted fields | Deployment permissions may block all metrics; explicit unavailable is correct |
| Unexpected interface availability | New/unexpected file or driver appears | Strict allowlist/name/type check; reject unexpected extras; no generic probing or fallback | Kernel/driver evolution requires allowlist review/versioning |
| Forged provenance | Caller metadata/JSON claims host origin or trusted flags | R2.3/R2.4 scanning and quarantine; separate sealed producer attestation for future trusted origin; reject fixture-forged claims | Attestation design not implemented; trusted host observation remains false |
| Compromised/untrusted host data | Host/kernel or local attacker supplies deceptive values | Treat all host-mediated values as untrusted data; provenance/limitations; no hardware-validation or safety promotion without attestation; bounded output/redaction | No cryptographic trust anchor exists in R3.0; host compromise remains residual |

### 5.2 Future read-only allowlist and enforcement

The future allowlist is a versioned, immutable policy object bound into the
approval session. Enforcement must happen in layers; none of these layers may
silently broaden another:

1. **Policy layer:** require a non-default approved session containing an
   opaque session/approval reference, policy version, allowed source IDs/roots,
   allowed relative attribute names, roles/relationships, units, and bounds.
   Missing/expired/ambiguous approval denies the operation before any read.
2. **Binding layer:** require explicit device/source selection; bind each
   selected source to one observed descriptor and approved root. Reject
   duplicates, unknown IDs, ambiguous candidates, and transport relabeling.
3. **Name layer:** require exact allowlisted relative attribute names from the
   versioned contract; reject absolute paths, drive/UNC forms, traversal,
   hidden/empty segments, wildcards, control/NUL bytes, unknown names, and
   write-capable interfaces (for example `brightness`).
4. **Filesystem layer:** use a reviewed descriptor-based primitive, not lexical
   string checks alone: open with read-only/no-follow semantics where supported,
   walk/verify containment against the approved root descriptor, verify the
   opened object is a regular file and remains within the approved source, check
   size/read bounds on the opened descriptor, and reject symlink/replace races.
   If the platform cannot provide the required guarantees, the feature remains
   disabled or requires explicit documented risk acceptance.
5. **Read/parse layer:** bounded strict UTF-8/plain-decimal/status parsing,
   finite/range checks, explicit unavailable/invalid/removed/permission states;
   no coercion, zero filling, magnitude guessing, or fallback interface.
6. **Session/output layer:** include session/source/freshness/issue metadata with
   absolute roots and sensitive descriptors redacted from portable records and
   reports; enforce one bounded snapshot per approved call; no background loop,
   daemon installation, privileged retry, network, subprocess, or legacy import.

Allowlist enforcement is deny-by-default. Any unexpected file, interface, root
change, or parser version mismatch is rejected/deferred. Allowlist changes
require reviewed policy/version updates and new tests; they cannot be enabled by
ordinary metadata or fixture JSON.

### 5.3 Trust, safety, and approval gates

- **No live acquisition or hardware validation exists in R3.0.** No proposed
  R3.1+ milestone is automatically authorized by this document.
- **No trusted host observation may be claimed until a separately reviewed attestation design exists.** A future producer must use a sealed
  issuer/capability bound to session, allowlist/policy, source identity, read
  evidence, timestamps, and freshness; fixture JSON, ordinary metadata, caller
  booleans, or public dataclass constructors must not be able to mint it.
- Until that attestation is implemented and approved, all future
  host-mediated/acquired evidence remains untrusted external data and must keep
  `trusted_host_observation=False`, `hardware_observed=False`,
  `hardware_validated=False` wherever those flags are exposed. `read_only=True`,
  `advisory_only=True`, and `execution_performed=False` remain invariant.
- **Explicit approval gates:** Gate 0 = design only (this document); Gate A =
  approved policy/allowlist and session manifest; Gate B = isolated simulated
  filesystem/integration tests; Gate C = security/code review including
  TOCTOU/symlink/redaction; Gate D = explicitly approved, bounded USB-only
  hardware test; Gate E = independent hardware validation/calibration. Gates
  are cumulative and independently recorded; no gate implicitly authorizes the
  next. Stage D/E are not performed in R3.0.
- **Excluded paths:** `/sys`, `/proc`, `/dev`, `/run`, `/var/run` live trees,
  device nodes, mount/partition/SSD operations, blocks/ioctls, power/thermal/
  backlight/network control, subprocesses, and legacy control modules remain
  forbidden outside an explicitly authorized future adapter/policy. No legacy
  fallback is allowed.
- **Resource/privacy controls:** one snapshot per call, bounded read size/count,
  bounded issue/log output, no hostname/username/serial/MAC/SSID/IP/absolute
  root leakage in portable output, and deterministic behavior under load.
- **Remaining risks:** host/kernel compromise, driver bugs, stale/misleading
  descriptors, filesystem implementation differences, clock manipulation,
  policy misconfiguration, and missing kernel primitives cannot be eliminated
  by this design. They must remain visible limitations and be tested before any
  live authorization.

## 6. Staged Testing Strategy

No stage in this section authorizes live access. Only existing R2 fixture tests
were executed for R3.0. Future stages are sequential and approval-gated; Stages
D and E were not performed. Stage D and Stage E remain explicitly prohibited
without separate approval.

| Stage | What is tested | Prohibited | Required isolation | Required approvals | Acceptance criteria |
| --- | --- | --- | --- | --- | --- |
| **A. Pure unit tests** | Parsers, unit/range rules, status/flag maps, freshness math, identity/selection conflicts, policy predicates, trust scanning/sanitization, immutability, redaction helpers, error/issue serialization | Any host path read, sysfs/proc/dev/run root, subprocess/network, real device access, privilege use, system control | In-memory only; no filesystem or OS device calls; no legacy control imports | Repository test authorization only; no hardware approval | Deterministic pass, no mutation/side effects, malformed/adversarial cases return structured outcomes, safety flags invariant |
| **B. Synthetic fixtures** | End-to-end capture/validation/canonical normalization/trust-aware reporting using synthetic bundles, fixture JSON, mock clocks, fake descriptors, partial/stale/conflict/removal cases | Live roots, actual device nodes, kernel access, subprocess/network, hardware, legacy fallback, real time dependence | In-memory synthetic objects and explicitly generated data; injectable clock/provider | Repository test authorization; no live or hardware approval | Reproducible outputs, no fabricated values, provenance/trust boundaries, R2 regressions pass |
| **C. Simulated filesystem fixtures** | Temporary isolated fixture trees: relative allowlist enforcement, traversal/symlink/replace/TOCTOU simulations, missing/permission/malformed/oversized files, removal, source-root containment, race regression hooks | Real `/sys`, `/proc`, `/dev`, `/run`, device nodes, internal SSD/mounts, root privileges, network/subprocess, legacy collectors | Dedicated temporary directory sandbox outside protected roots; no real protected-path literals as roots; mocked/fault-injected filesystem primitives where needed | Repository test authorization plus security review of test harness; no live hardware approval | Adversarial cases rejected safely before/between reads; no path escape; no writes; deterministic issue codes; no traceback; cleanup verified |
| **D. Isolated integration tests** | Approved component boundaries in a controlled container/VM-like test environment using simulated/mock host interfaces; schema/bridge/R2.4/R1 integration with session/freshness/redaction; no live hardware dependency | Any real `/sys`/`/proc`/`/dev`/`/run` access, physical USB/device access, host power control, privileged operation, network, or production daemon | Explicitly approved isolated test environment; mocked kernel interface boundary; no host device passthrough; no persistent service | Gate A policy/allowlist + Gate B/C review + explicit Stage D authorization for the isolated environment | All integrations deterministic; trust remains untrusted without attestation; failure/degradation/redaction checks pass; no host changes |
| **E. Explicitly approved USB-only hardware tests (future)** | Only if separately justified and approved: bounded read-only USB battery fixture on authorized Linux hardware; session/allowlist enforcement, descriptor/identity checks, tolerance of device removal, permission and malformed-input behavior, redaction, operator stop conditions | Platform/ACPI/internal-SSD access without separate approval; writes/control/privileged/network/subprocess; enumeration beyond approved session; hardware compatibility or battery-life claims | Dedicated authorized Linux test machine/USB battery, non-privileged account, approved session, recorded evidence location, explicit stop/rollback plan; no internal SSD access | Gate A + B + C + D and separate explicit Stage E/USB hardware approval; `hardware_validated` remains false until separate validation milestone | Recorded raw/limited evidence, expected safe failure on injected/foreign paths, no writes/control, no sensitive data leakage, reviewed limitation report; any deviation stops testing |

## 7. Bounded Future Implementation Roadmap

Each milestone below is proposed only. Completion of one milestone does not
authorize the next, and none authorizes live acquisition or hardware access by
itself. Every milestone must preserve R2 behavior and add no dependency without
separate review.

### R3.1 — Acquisition schema, session, and identity contract

- **Objective:** define versioned pure-data models for sessions, source
  bindings, device/source identities, relationships, freshness policy,
  provenance classes, issues, and explicit partial/error states.
- **Scope:** schema/validation/serialization/immutability only; no filesystem,
  OS, device, or legacy module access.
- **Dependencies:** R2.7 closure; R2.1 schema/validation concepts; R2.3/R2.4
  trust model.
- **Safety restrictions:** no live I/O, no auto-selection, no transport
  relabeling, no trusted host observation construction from fixture/public
  metadata, no execution/control fields.
- **Tests:** Stage A pure unit tests and Stage B synthetic fixtures; schema
  round trips, ambiguity/conflict, malformed/partial/stale cases, redaction
  placeholders, mutation protection.
- **Completion:** reviewed schema/versioning contract, deterministic strict JSON,
  no R2 behavior changes, and explicit list of unresolved host/attestation gaps.

### R3.2 — Policy, allowlist, and approval model

- **Objective:** implement pure-data policy evaluation for explicit sessions,
  allowlisted relative names/units/roles, approved roots, bounds, and deny-by-
  default gating.
- **Scope:** in-memory policy/validation only; no live root resolution or read.
- **Dependencies:** R3.1; R2.0/R2.2 allowlist/privacy requirements.
- **Safety restrictions:** default deny; approval references are metadata only,
  never proof of host observation; no legacy import/subprocess/control.
- **Tests:** Stage A/B policy matrix, missing/expired/ambiguous approval,
  duplicate/invalid names, protected paths, allowlist-version mismatch, and
  no-fallback behavior.
- **Completion:** deterministic policy results/issues, explicit approval gate
  documentation, and no filesystem or hardware access.

### R3.3 — Simulated secure reader and filesystem threat controls

- **Objective:** design and implement reader primitives against temporary
  simulated directories with reviewed descriptor/containment/no-follow/bounded
  read semantics and race-injection hooks.
- **Scope:** temporary fixture sandbox only; no real `/sys`, `/proc`, `/dev`,
  `/run`, device nodes, mounts, or internal SSD access.
- **Dependencies:** R3.2; Gate B/C review; existing R2.1 parser/mapping rules.
- **Safety restrictions:** no live host paths, no privileged operation, no
  subprocess/network/write/control; lexical checks are only one ingredient;
  platform limitations must fail closed.
- **Tests:** Stage C simulated filesystem tests for traversal, symlink,
  replacement/TOCTOU, permissions, missing/removed files, oversized/malformed
  content, unexpected interfaces, and cleanup.
- **Completion:** security review of reader primitive and fault-injection
  evidence, no writes inode changes, and documented residual OS/kernel risks;
  still no live acquisition authorization.

### R3.4 — Simulated acquisition session and canonical capture assembly

- **Objective:** orchestrate one bounded session over simulated files, producing
  R3.1 session records and an R2.1-compatible capture bundle plus freshness,
  source, conversion, and partial/removal metadata.
- **Scope:** simulated filesystem and fixture data only; no real device or
  daemon.
- **Dependencies:** R3.1–R3.3; R2.5 canonical evaluator; R2.1 bridge.
- **Safety restrictions:** one snapshot per approved call; no polling loop,
  fallback, legacy reader, zero filling, transport relabeling, or trusted-host
  claim.
- **Tests:** Stage B/C deterministic assembly, multi-battery/AC/thermal
  ambiguity and conflict, device removal, stale/cadence gaps, malformed/partial
  fields, mapping/unit metadata, and R2 regression suite.
- **Completion:** end-to-end simulated capture report through R2.4/R1 with
  invariant flags and explicit limitations; no live path/hardware code enabled.

### R3.5 — Trusted producer attestation design

- **Objective:** separately review and design a sealed producer/session
  attestation mechanism that can eventually authorize truthful trusted-host
  observation without weakening R2 fixture boundaries.
- **Scope:** design/interface and adversarial fixture-forgery tests only;
  attestation implementation requires separate approval.
- **Dependencies:** R3.1/R3.4 session/source/provenance contracts; R2.3/R2.4
  trust boundaries; Gate C security review.
- **Safety restrictions:** no public boolean/metadata constructor can mint
  trusted origin; no live host access; no hardware validation or execution;
  fixture JSON must remain unable to forge trusted flags.
- **Tests:** fixture-to-host forgery, replay/session mismatch, tamper/mutation,
  downgrade, redaction, and compatibility tests.
- **Completion:** reviewed attestation threat model and explicit go/no-go
  criteria; until implemented/approved all outputs retain
  `trusted_host_observation=False`.

### R3.6 — Versioned bridge and trust-aware reporting integration

- **Objective:** define reviewed additive bridge/schema behavior for future
  live/simulated sessions: origin, freshness, source/session metadata, issues,
  conditional R1 wording, and trust-aware Phase 3/5/6 propagation.
- **Scope:** schema/adapter design and simulated integration tests; preserve
  R1 schema-v1 fixture outputs.
- **Dependencies:** R3.1/R3.4/R3.5; R2.4 trust-aware APIs; R2.1/R2.5 result
  models.
- **Safety restrictions:** no live host call inside pure reporting; no legacy
  fallback; `hardware_validated=False` and advisory/read-only invariants remain;
  no safety-gate promotion without approved attestation.
- **Tests:** Stage B/C synthetic/simulated integration, serialization round
  trips, provenance/trust, freshness/stale rejection, and full R2 regression.
- **Completion:** versioned compatibility matrix and reported limitations; no
  hardware validation claim.

### R3.7 — Explicitly approved USB-only hardware validation (future gate)

- **Objective:** if separately justified, run a bounded, read-only, explicitly
  approved USB-only hardware test in the Stage E environment to validate the
  proposed session/allowlist/read/error behavior.
- **Scope:** only authorized test hardware/session; no internal SSD, platform/
  ACPI expansion, writes, control, subprocess, network, or privilege escalation.
- **Dependencies:** R3.1–R3.6, Gate A–D approvals, separate written Stage E/USB
  authorization, recorded test/stop plan.
- **Safety restrictions:** stop on unexpected path/device/behavior; no fallback
  or auto-selection; no compatibility/battery-life claim; hardware validation
  remains false until an independent calibration/validation milestone.
- **Tests:** Stage E acceptance checks in §6 with recorded evidence and
  adversarial/foreign-path rejection; no test is authorized by R3.0 itself.
- **Completion:** reviewed evidence and explicit go/no-go decision for any later
  live milestone; otherwise remain disabled. R3.0 stops before this gate.

## 8. Open Decisions, Residual Risks, and Closure

Before any future implementation is authorized, the following decisions must be
resolved in reviewed milestone designs:

- Exact reviewed descriptor-based reader primitive and supported Linux kernel
  guarantees (including no-follow/containment on the target distribution);
  failure to provide them must keep live acquisition disabled.
- Final allowlist contents, source-root/device binding syntax, and policy/
  approval storage without exposing host identity or secrets.
- Primary-battery/multi-source relationship schema, conflict precedence (never
  implicit), and R1/report schema versioning for live/fixture distinction.
- Freshness clock authority, max-age/grace policy, interrupted-session handling,
  and deterministic replay/fixture behavior.
- Sealed producer attestation design and whether trusted host observation can
  ever satisfy kernel-only safety gates without a separate safety review.
- Redaction/privacy policy for source roots, descriptors, logs, and reports;
  resource limits for polling, output/log growth, and repeated access.
- Explicit Stage D/E approval and test procedure; no milestone authorizes these
  automatically.

**Residual risk statement:** this is a design document, not a security
certification. Incorrect/misconfigured policy, host/kernel compromise, driver
and filesystem edge cases, stale or deceptive data, clock manipulation, and
missing kernel primitives remain risks. No trusted host observation or hardware
validation may be claimed until a separately reviewed attestation and validation
milestone exists.

## 9. R3.0 Verification Summary

- Documentation consistency checks: closure/status/README/project-structure
  references and required safety statements verified, exit **0**.
- Existing full unittest suite: **521 tests, OK (1 skipped)**, genuine Python
  process exit **0**.
- `git diff --check`: exit **0**.
- Static audit: no acquisition/live-host/hardware/control code added; no R2
  source, Phase 2 USB gate, dependency, or existing test changes; R2 behavior
  unchanged. Staged secret/credential audit: **0 findings**.
- No live Linux/USB/hardware, `/sys`/`/proc`/`/dev`/`/run`, mount/SSD,
  subprocess, network, privilege, or system-control access occurred.
- Stages D and E were not performed; no stage D/E test or live/hardware test was performed. Stage D/E remain future approval-gated work.

**Document status:** R3.0 acquisition readiness and safety architecture is
complete as design/documentation only. R2 remains closed and unchanged; live
acquisition, hardware validation, execution, and R3.1+ implementation have not
started. R3.0 stops here.
