# Changelog

All notable changes to `StellarSigncheck/signcheck-packs` are documented in this file.

## [0.2.0] - 2026-12-27

### Added
- `packs/soroban-cap85-governed/policy.toml`: Governed CAP-85 allowlist policy pack (`on_indeterminate = "block"`, `on_resolved = "allow"`, example `allowed_owners`, `allowed_wasm_hashes`, and `blocked_wasm_hashes`) for operators using opt-in `--rpc-url` Wasm hash resolution.
- Deterministic offline `diff` regression fixture pairs under `fixtures/diff/`:
  - `seq_shift_left.xdr.b64` / `seq_shift_right.xdr.b64` (`--ignore-sequence --fail-on-change` -> exit `0`, `identical: true`)
  - `soroban_args_left.xdr.b64` / `soroban_args_right.xdr.b64` (`--fail-on-escalation` -> exit `2`, `highest_risk: "CRITICAL"`)
  - `create_wasm_left.xdr.b64` / `create_wasm_right.xdr.b64` (`--fail-on-escalation` -> exit `2`, `highest_risk: "CRITICAL"`)
- Extended `tests/verify_packs.py` to validate `soroban-cap85-governed` and assert all offline `diff` fixture pairs.

### Changed
- Pinned CI verification binary to `stellar-signcheck v0.2.0` (`x86_64-unknown-linux-gnu` SHA-256 `903d9b67fb063e93120994e2ff0ac12ef233f1a63a368eba6854a5a56f748415`).
- Updated `manifest.json` (`signcheck_min_version` and `signcheck_tested_version` set to `0.2.0`) with the verified SHA-256 digest for `soroban-cap85-governed`.

## [0.1.0] - 2026-12-26

### Added
- Initial 5 curated TOML v1 policy packs (`treasury-strict`, `treasury-strict-mainnet`, `treasury-strict-testnet`, `soroban-defi-standard`, `ci-release-gate`), synthetic Protocol 30 fixtures, `manifest.json`, and offline CI verification harness.
