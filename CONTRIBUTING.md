# Contributing to StellarSigncheck Policy Packs

## Verification Before Opening a PR

1. Run `python3 tests/verify_packs.py --bin /path/to/stellar-signcheck` using the published `stellar-signcheck 0.1.0` binary.
2. Update `manifest.json` whenever any `packs/*/policy.toml` changes so SHA-256 hashes and rule counts match `stellar-signcheck policy validate --format json`.
3. Ensure zero em dashes appear in `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `docs/`, `packs/`, `assets/`, or `.github/`.

## Branching, Commits & Hygiene

- Never commit directly to `main`; open pull requests from feature branches.
- Stage explicit file paths (`git add <files>`); avoid blanket staging.
- Use Conventional Commits without AI co-author trailers or attribution footers.
- Do not add automated dependency-update bots (Dependabot, Renovate).
- Solo maintainer (`lockoabosede8-byte`) reviews PRs sequentially after CI and Security checks pass.
