<p align="center">
  <img src="assets/logo.svg" alt="StellarSigncheck Packs logo" width="96" height="96" />
</p>

<h1 align="center">StellarSigncheck Policy Packs</h1>

<p align="center">
  Versioned TOML v1 policy packs and synthetic Protocol 30 adversarial XDR fixtures for <code>stellar-signcheck</code>.
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-blue.svg" alt="MIT License" /></a>
  <a href="https://github.com/StellarSigncheck/signcheck-packs/actions/workflows/ci.yml"><img src="https://github.com/StellarSigncheck/signcheck-packs/actions/workflows/ci.yml/badge.svg" alt="CI Status" /></a>
</p>

---

## Curated Policy Packs (`signcheck v0.3.0`)

| Pack ID | Network Pin | Rules | Intended Use |
| :--- | :--- | ---: | :--- |
| `treasury-strict` | None (network-agnostic) | 12 | High-value multisig and treasury baseline |
| `treasury-strict-mainnet` | `mainnet` (`7ac33997...`) | 13 | Production Mainnet treasury signing gate |
| `treasury-strict-testnet` | `testnet` (`cee0302d...`) | 13 | Testnet treasury signing gate |
| `soroban-defi-standard` | None (network-agnostic) | 12 | Balanced DeFi and Soroban dApp guardrails |
| `soroban-cap85-governed` | None (network-agnostic) | 12 | Governed CAP-85 allowlist baseline for opt-in `--rpc-url` resolution |
| `soroban-upgrade-governed` | None (network-agnostic) | 9 | Protocol 30 Soroban resource, TTL lifecycle, and opt-in RPC contract Wasm hash governance |
| `soroban-upgrade-governed-mainnet` | `mainnet` (`7ac33997...`) | 10 | Mainnet-pinned Protocol 30 Soroban resource, TTL lifecycle, and opt-in RPC contract Wasm hash governance |
| `soroban-upgrade-governed-testnet` | `testnet` (`cee0302d...`) | 10 | Testnet-pinned Protocol 30 Soroban resource, TTL lifecycle, and opt-in RPC contract Wasm hash governance |
| `classic-issuer-strict` | None (network-agnostic) | 7 | Strict Classic asset-issuer clawback and flag governance |
| `ci-release-gate` | None (network-agnostic) | 11 | CI pre-signing workflow for contract releases |

All 10 pack SHA-256 hashes and rule counts are indexed in [`manifest.json`](manifest.json) and verified against the published `stellar-signcheck 0.3.0` binary.

## Quick Start

Validate or explain a pack with `stellar-signcheck 0.3.0`:

```bash
stellar-signcheck policy validate packs/treasury-strict-mainnet/policy.toml --format json
stellar-signcheck policy explain --policy packs/soroban-upgrade-governed/policy.toml --format human
```

Gate a transaction against a network-pinned pack:

```bash
stellar-signcheck check fixtures/clean_classic_bounded.xdr.b64 \
  --policy packs/treasury-strict-testnet/policy.toml \
  --network testnet \
  --format human
# Verdict: PASS (exit 0)
```

Compare two transaction envelopes offline with `stellar-signcheck diff` (`json` or `sarif`):

```bash
stellar-signcheck diff \
  fixtures/diff/soroban_args_left.xdr.b64 \
  fixtures/diff/soroban_args_right.xdr.b64 \
  --fail-on-escalation \
  --format sarif
# Exit 2 (SC-DIFF-001 CRITICAL)
```

Run the full offline pack, fixture, and `diff` regression suite:

```bash
python3 tests/verify_packs.py --bin /path/to/stellar-signcheck
# ALL_PACK_VERIFICATION_CHECKS_PASSED
```

## Security & Threat Boundaries

- All fixtures under `fixtures/` and `fixtures/diff/` are 100% synthetic Protocol 30 XDR payloads. Never commit real secret keys (`S...`), seeds, or production credentials.
- Network-pinned packs (`treasury-strict-mainnet`, `treasury-strict-testnet`, `soroban-upgrade-governed-mainnet`, `soroban-upgrade-governed-testnet`) fail closed with exit code `3` if `--network` / `--network-passphrase` is omitted, and exit code `2` (`SC-POLICY-001`) if the wrong network is supplied.
- Offline checks cannot resolve CAP-85 external executable Wasm hashes; all 6 packs fail closed on `SC-CAP85-001` when run offline. Replace the placeholder owner StrKey and Wasm hashes in `soroban-cap85-governed` before enforcing with `--rpc-url`.

## Documentation

- [Pack Catalog & Rule Comparison](docs/PACK_CATALOG.md)
- [Public Claims Matrix](docs/CLAIMS_MATRIX.md)
- [Security Policy](SECURITY.md)
- [Contributing Guide](CONTRIBUTING.md)
