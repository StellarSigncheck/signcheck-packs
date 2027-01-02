# Changelog

All notable changes to `StellarSigncheck/signcheck-packs` are documented in this file.

## [Unreleased]

### Added
- `packs/soroban-upgrade-governed-mainnet/policy.toml` and `packs/soroban-upgrade-governed-testnet/policy.toml`: network-pinned variants of `soroban-upgrade-governed` (`expected_network` and `expected_network_id` set, 10 configured rules each).
- `tests/verify_packs.py` coverage for both variants: `policy validate`, deterministic `policy explain`, omitted-network exit `3` (`ERR_NETWORK_CONTEXT_REQUIRED`), mismatched-network exit `2` (`SC-POLICY-001`), matching-network parity with the unpinned baseline, and `--network-passphrase` matching, wrong-network, and custom-passphrase cases.

### Changed
- Updated `manifest.json` to index all 10 packs (existing 8 packs and their manifest entries unchanged).

## [0.3.0] - 2027-01-02

### Added
- `packs/soroban-upgrade-governed/policy.toml`: Protocol 30 Soroban governance pack configuring `[rules.soroban_resources]`, `[rules.soroban_state_lifecycle]`, `[rules.soroban_contract_wasm]`, `[rules.cap85_external_executables]`, and footprint/deployment controls.
- `packs/classic-issuer-strict/policy.toml`: Strict Classic asset-issuer governance pack configuring `[rules.classic_issuer_controls]` alongside core Classic guardrails.
- Synthetic Protocol 30 fixtures `fixtures/attack_soroban_ttl_restore.xdr.b64` and `fixtures/attack_classic_issuer_flags.xdr.b64`.
- Extended `tests/verify_packs.py` to run `policy validate` and deterministic `policy explain` across all 8 packs, verify the 2 new Protocol 30 packs, and validate deterministic `diff --format sarif` (SARIF 2.1.0, `SC-DIFF-001..004`) across all diff fixture pairs.

### Changed
- Pinned CI verification binary to `stellar-signcheck v0.3.0` (`x86_64-unknown-linux-gnu` SHA-256 `65ce02782e17b902aeda809956621bfba2539a457ead2d9d26d8154804cbcf7a`).
- Updated `manifest.json` (`signcheck_min_version` and `signcheck_tested_version` set to `0.3.0`) with all 8 packs and verified SHA-256 digests.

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
