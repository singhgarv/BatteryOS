# BatteryOS Engineering Hygiene (V0.4–V0.7)

- **Date:** 2026-12-28
- **Python compatibility:** `pyproject.toml` declares `requires-python = ">=3.10"`; the Ubuntu CI matrix covers Python 3.10, 3.11, 3.12, 3.13 and 3.14, including the V0.6 focused trust-integrity/replay/audit tests. V0.7 is documentation/decision-only and changes no Python support or CI configuration. The local development environment uses Python 3.14.3 on Windows 11. No other interpreter is locally installed; CI is the source of cross-version results.
- **Runtime dependencies:** `dependencies = []`. The core libraries, tests and static audit utilities use the Python standard library. No third-party lint, type-checker, test framework or cryptography dependency is required to run CI. V0.6/V0.7 production-provider/custody and cryptographic dependency decisions remain fail-closed and pending explicit owner approval rather than introducing an unreviewed dependency.

## Tooling evaluation

| Area | Current approach | Decision |
| --- | --- | --- |
| Unit/integration tests | Standard-library `unittest`; `python -m unittest discover -s tests -p "test_*.py"` | Retain; no pytest dependency added |
| Compilation | `python -m compileall -q` on all Python trees | Required in every CI matrix job |
| Import/forbidden-execution boundaries | AST-based V0.2/V0.3/V0.4 tests over source and package graphs | Retain and extend with focused V0.4 checks |
| Lint/type checking | No `ruff`, `mypy`, `pyright` or `black` installed; no configuration introduced | Re-evaluated in V0.5–V0.7: keep dependency-free; no lightweight candidate clearly justified adding dependency/license/CI surface without a reviewed tooling milestone |
| Diff hygiene | `git diff --check` and staged diff review | Required before commit and in CI |
| Secret/private-data audit | Local changed-file pattern audit plus test-only synthetic key confinement | Required before commit; never place production keys or credentials in repository/CI |

## Subprocess and network scope

- Application code in R1–R4 packages has no arbitrary subprocess, shell, network, socket, HTTP or privilege path. R3/R4 package imports are guarded by AST tests.
- `src/batteryos/hardware/profile.py` invokes only read-only `powerprofilesctl get` and is not a legacy control.
- `scripts/build_ubuntu_live_image.py` is a deferred privileged deployment/build script. It is not imported by runtime code, not invoked by CI and was not run in V0.4.
- Test-only subprocess use is limited to deterministic local CLI tests that invoke the current Python interpreter on synthetic simulation scripts; it is not a host control path.
- No application code or CI step accesses a real battery, USB/device, hardware, `/sys`, `/proc` or `/dev` interface for V0.4 validation.

## Repository metadata and license

No open-source license has been selected by the project owner at V0.4–V0.7. See `docs/licensing.md`; publishing/distribution licensing is an explicit owner decision, not silently inferred from repository visibility. Any future cryptographic, lint or type dependency must also pass license and supply-chain review. V0.7 proposes no dependency/license selection and records license selection as pending owner decision D-02.
