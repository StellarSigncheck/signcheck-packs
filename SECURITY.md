# Security Policy

## Reporting a Vulnerability

Do **not** open public issues for policy bypasses, misconfigured network pins, or fixture leaks.

Report vulnerabilities privately via GitHub Security Advisories on `StellarSigncheck/signcheck-packs`:
https://github.com/StellarSigncheck/signcheck-packs/security/advisories/new

## Synthetic Fixture Rule

- Every fixture in `fixtures/` MUST be synthetic.
- Never submit real Stellar secret keys (`S...`), seeds, production keystores, or personal data.
- CI runs Gitleaks (`v8.24.2`, SHA-256 verified) across full git history on every PR and push.
