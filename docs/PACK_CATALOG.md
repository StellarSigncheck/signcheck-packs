# Policy Pack Catalog (`schema_version = "1"`)

Rule-by-rule comparison across all 5 curated policy packs verified with `stellar-signcheck 0.1.0`.

| Rule ID | `treasury-strict` | `treasury-strict-mainnet` | `treasury-strict-testnet` | `soroban-defi-standard` | `ci-release-gate` |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `SC-POLICY-001` (Network Pin) | Not pinned | `mainnet` (`block`) | `testnet` (`block`) | Not pinned | Not pinned |
| `SC-CLASSIC-001` (`AccountMerge`) | `block` | `block` | `block` | `block` | `block` |
| `SC-CLASSIC-002` (`SetOptions` signers) | `block` | `block` | `block` | `block` | `block` |
| `SC-CLASSIC-003` (`SetOptions` flags) | `block` | `block` | `block` | `warn` | `block` |
| `SC-CLASSIC-004` (`ChangeTrust`) | `block` (no `i64::MAX`, max `1e12` stroops) | `block` (no `i64::MAX`, max `1e12` stroops) | `block` (no `i64::MAX`, max `1e12` stroops) | `block` (no `i64::MAX`) | `block` (no `i64::MAX`) |
| `SC-CLASSIC-005` (`Clawback`) | `block` | `block` | `block` | `block` | `block` |
| `SC-CLASSIC-006` (Max Fee) | `block` (`100_000` stroops) | `block` (`100_000` stroops) | `block` (`100_000` stroops) | `block` (`1_000_000` stroops) | `block` (`5_000_000` stroops) |
| `SC-CLASSIC-007` (`TimeBounds`) | `block` (req, no open, max `3600s`) | `block` (req, no open, max `3600s`) | `block` (req, no open, max `3600s`) | `warn` (req, no open, max `86400s`) | `block` (req, no open, max `14400s`) |
| `SC-SOROBAN-001` (Sub-Invocations) | `block` (`max_depth = 2`) | `block` (`max_depth = 2`) | `block` (`max_depth = 2`) | `block` (`max_depth = 4`) | `block` (`max_depth = 6`) |
| `SC-SOROBAN-004` (Deploy / Wasm) | `block` | `block` | `block` | `block` | `warn` |
| `SC-SOROBAN-005` (Footprint Writes) | `block` (instance + code) | `block` (instance + code) | `block` (instance + code) | `block` (instance + code) | Not configured |
| `SC-CAP84-001` (`W...` Muxed) | `block` | `block` | `block` | `warn` | `warn` |
| `SC-CAP85-001` (`ExternalRef`) | `block` (`on_indeterminate = block`) | `block` (`on_indeterminate = block`) | `block` (`on_indeterminate = block`) | `block` (`on_indeterminate = block`) | `block` (`on_indeterminate = block`) |
