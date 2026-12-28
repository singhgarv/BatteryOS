# BatteryOS Licensing Decision

- **Decision date:** 2026-12-28
- **Decision:** No open-source license has been selected for this repository at V0.4–V0.7. Until the project owner selects and commits a license, the default “all rights reserved” position applies: no permission is granted to copy, modify, distribute or use the project beyond rights provided by applicable law or the repository hosting terms.
- **Reason:** The project owner has not authorized a specific license choice. V0.4–V0.7 must not silently choose a legal license or imply production/redistribution permission. This is an explicit deferred decision rather than an omitted file.
- **Recommended follow-up:** The project owner should choose and review a standard license (for example MIT or Apache-2.0, or a different license consistent with intended use) and add the corresponding `LICENSE` file and `pyproject.toml` license metadata in a dedicated reviewed change. Any future cryptographic signer dependency (for example `cryptography` or `PyNaCl`) must be assessed for license compatibility before introduction.
- **Current repository metadata:** `pyproject.toml` has no `license` field and there is no `LICENSE` file. This is recorded as remaining L-7 hygiene work rather than represented as an open-source license. V0.6 did not introduce a cryptographic dependency or private keys; V0.7 is documentation-only and records license/dependency selection as pending owner decisions D-01/D-02.

No production secrets, signing keys, credentials or private data are part of this decision or repository.
