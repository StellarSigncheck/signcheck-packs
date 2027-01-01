#!/usr/bin/env python3
"""Deterministic verification harness for StellarSigncheck policy packs."""

import argparse
import json
import pathlib
import subprocess
import sys


def run_cmd(cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return proc.returncode, proc.stdout, proc.stderr


def verify_manifest(bin_path: str, repo_root: pathlib.Path):
    manifest_path = repo_root / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["manifest_schema_version"] == "1"

    disk_packs = sorted(
        str(p.relative_to(repo_root))
        for p in (repo_root / "packs").glob("*/policy.toml")
    )
    manifest_paths = sorted(entry["path"] for entry in manifest["packs"])
    assert disk_packs == manifest_paths, f"manifest mismatch: {disk_packs} != {manifest_paths}"
    assert len(manifest["packs"]) == 8, f"expected 8 packs, found {len(manifest['packs'])}"

    for entry in manifest["packs"]:
        pack_path = repo_root / entry["path"]
        assert pack_path.is_file(), f"missing pack: {pack_path}"
        rc, out, err = run_cmd([bin_path, "policy", "validate", str(pack_path), "--format", "json"])
        assert rc == 0, f"policy validate failed for {entry['id']}: {err}"
        data = json.loads(out)
        assert data["valid"] is True
        assert data["schema_version"] == entry["schema_version"]
        assert data["policy_sha256"] == entry["sha256"], f"sha256 mismatch for {entry['id']}"
        assert data["expected_network"] == entry["expected_network"]
        assert data["expected_network_id"] == entry["expected_network_id"]
        assert data["configured_rule_count"] == entry["rule_count"]

        rc_exp1, exp1, err_exp1 = run_cmd([bin_path, "policy", "explain", "--policy", str(pack_path), "--format", "json"])
        assert rc_exp1 == 0, f"policy explain failed for {entry['id']}: {err_exp1}"
        rc_exp2, exp2, _ = run_cmd([bin_path, "policy", "explain", "--policy", str(pack_path), "--format", "json"])
        assert rc_exp2 == 0 and exp1 == exp2, f"policy explain non-deterministic for {entry['id']}"
        exp_data = json.loads(exp1)
        assert exp_data["policy_sha256"] == entry["sha256"]
        print(f"OK policy validate+explain: {entry['id']} (rules={entry['rule_count']}, sha256={entry['sha256'][:12]}...)")


def run_check(bin_path: str, fixture: pathlib.Path, policy: pathlib.Path, extra_args=None, fmt="json"):
    cmd = [bin_path, "check", str(fixture), "--policy", str(policy), "--format", fmt]
    if extra_args:
        cmd.extend(extra_args)
    return run_cmd(cmd)


def assert_case(bin_path, repo_root, name, fixture_name, pack_id, expected_rc, expected_verdict=None, expected_rules=None, extra_args=None):
    fixture = repo_root / "fixtures" / fixture_name
    policy = repo_root / "packs" / pack_id / "policy.toml"
    rc, out, err = run_check(bin_path, fixture, policy, extra_args=extra_args, fmt="json")
    assert rc == expected_rc, f"[{name}] expected rc={expected_rc}, got {rc}; stderr={err}; stdout={out}"
    if expected_verdict is not None:
        rep = json.loads(out)
        assert rep["verdict"] == expected_verdict, f"[{name}] expected verdict={expected_verdict}, got {rep['verdict']}"
        if expected_rules:
            found = {f["rule_id"] for f in rep["findings"]}
            for r in expected_rules:
                assert r in found, f"[{name}] expected rule {r} in {found}"
    print(f"OK check: {name} (rc={rc})")
    return out


def assert_diff_case(bin_path, repo_root, name, left_rel, right_rel, expected_rc, expected_identical, expected_highest_risk, extra_args=None):
    left = repo_root / "fixtures" / left_rel
    right = repo_root / "fixtures" / right_rel
    cmd = [bin_path, "diff", str(left), str(right), "--format", "json"]
    if extra_args:
        cmd.extend(extra_args)
    rc, out, err = run_cmd(cmd)
    assert rc == expected_rc, f"[{name}] expected rc={expected_rc}, got {rc}; stderr={err}; stdout={out}"
    rep = json.loads(out)
    summary = rep["summary"]
    assert summary["identical"] is expected_identical, f"[{name}] expected identical={expected_identical}, got {summary['identical']}"
    assert summary["highest_risk"] == expected_highest_risk, f"[{name}] expected highest_risk={expected_highest_risk}, got {summary['highest_risk']}"
    print(f"OK diff: {name} (rc={rc}, identical={summary['identical']}, highest_risk={summary['highest_risk']})")

    # Validate SARIF 2.1.0 diff output and determinism
    sarif_cmd = [bin_path, "diff", str(left), str(right), "--format", "sarif"]
    if extra_args:
        sarif_cmd.extend(extra_args)
    rc_s1, s1, err_s1 = run_cmd(sarif_cmd)
    assert rc_s1 == expected_rc, f"[{name} SARIF] expected rc={expected_rc}, got {rc_s1}: {err_s1}"
    rc_s2, s2, _ = run_cmd(sarif_cmd)
    assert rc_s2 == expected_rc and s1 == s2, f"[{name} SARIF] non-deterministic output"
    sarif = json.loads(s1)
    assert sarif["version"] == "2.1.0"
    rule_ids = {r["id"] for r in sarif["runs"][0]["tool"]["driver"]["rules"]}
    for expected_diff_rule in ("SC-DIFF-001", "SC-DIFF-002", "SC-DIFF-003", "SC-DIFF-004"):
        assert expected_diff_rule in rule_ids, f"missing {expected_diff_rule} in SARIF driver rules"
    results = sarif["runs"][0]["results"]
    if expected_identical:
        assert len(results) == 0, f"[{name} SARIF] expected 0 results for identical diff, got {len(results)}"
    else:
        assert len(results) > 0, f"[{name} SARIF] expected non-empty results for escalation diff"
        if expected_highest_risk == "CRITICAL":
            assert any(r["ruleId"] == "SC-DIFF-001" and r["level"] == "error" for r in results)
    print(f"OK diff sarif: {name} (results={len(results)})")


def verify_diff_fixtures(bin_path: str, repo_root: pathlib.Path):
    assert_diff_case(
        bin_path,
        repo_root,
        "seq_shift (--ignore-sequence --fail-on-change)",
        "diff/seq_shift_left.xdr.b64",
        "diff/seq_shift_right.xdr.b64",
        expected_rc=0,
        expected_identical=True,
        expected_highest_risk=None,
        extra_args=["--ignore-sequence", "--fail-on-change"],
    )
    assert_diff_case(
        bin_path,
        repo_root,
        "soroban_args (--fail-on-escalation)",
        "diff/soroban_args_left.xdr.b64",
        "diff/soroban_args_right.xdr.b64",
        expected_rc=2,
        expected_identical=False,
        expected_highest_risk="CRITICAL",
        extra_args=["--fail-on-escalation"],
    )
    assert_diff_case(
        bin_path,
        repo_root,
        "create_wasm (--fail-on-escalation)",
        "diff/create_wasm_left.xdr.b64",
        "diff/create_wasm_right.xdr.b64",
        expected_rc=2,
        expected_identical=False,
        expected_highest_risk="CRITICAL",
        extra_args=["--fail-on-escalation"],
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--bin", required=True, help="Path to stellar-signcheck binary")
    args = parser.parse_args()

    repo_root = pathlib.Path(__file__).resolve().parent.parent
    bin_path = args.bin

    rc, ver_out, err = run_cmd([bin_path, "--version"])
    assert rc == 0, f"--version failed: {err}"
    print(f"Using binary: {ver_out.strip()}")

    verify_manifest(bin_path, repo_root)

    # 1. Clean Classic bounded tx passes treasury-strict
    out1 = assert_case(bin_path, repo_root, "clean_classic vs treasury-strict", "clean_classic_bounded.xdr.b64", "treasury-strict", 0, "PASS")
    # Determinism check
    out2 = assert_case(bin_path, repo_root, "clean_classic determinism", "clean_classic_bounded.xdr.b64", "treasury-strict", 0, "PASS")
    assert out1 == out2, "non-deterministic JSON output detected"

    # 2. Classic attack fixtures blocked by treasury-strict
    assert_case(bin_path, repo_root, "account_merge vs treasury-strict", "attack_account_merge.xdr.b64", "treasury-strict", 2, "BLOCK", ["SC-CLASSIC-001"])
    assert_case(bin_path, repo_root, "set_options vs treasury-strict", "attack_set_options_takeover.xdr.b64", "treasury-strict", 2, "BLOCK", ["SC-CLASSIC-002"])
    assert_case(bin_path, repo_root, "change_trust_max vs treasury-strict", "attack_change_trust_max.xdr.b64", "treasury-strict", 2, "BLOCK", ["SC-CLASSIC-004"])
    assert_case(bin_path, repo_root, "open_timebounds vs treasury-strict", "attack_open_timebounds.xdr.b64", "treasury-strict", 2, "BLOCK", ["SC-CLASSIC-007"])
    assert_case(bin_path, repo_root, "fee_bump_excessive vs treasury-strict", "attack_fee_bump_excessive.xdr.b64", "treasury-strict", 2, "BLOCK", ["SC-CLASSIC-006"])

    # 3. Clean Soroban invoke passes treasury-strict & soroban-defi-standard
    assert_case(bin_path, repo_root, "clean_soroban vs treasury-strict", "clean_soroban_invoke.xdr.b64", "treasury-strict", 0, "PASS")
    assert_case(bin_path, repo_root, "clean_soroban vs soroban-defi-standard", "clean_soroban_invoke.xdr.b64", "soroban-defi-standard", 0, "PASS")

    # 4. Nested depth-3 Soroban auth: blocked by treasury-strict (max_depth=2), passes soroban-defi-standard (max_depth=4)
    assert_case(bin_path, repo_root, "nested_depth3 vs treasury-strict", "attack_soroban_nested_depth3.xdr.b64", "treasury-strict", 2, "BLOCK", ["SC-SOROBAN-001"])
    assert_case(bin_path, repo_root, "nested_depth3 vs soroban-defi-standard", "attack_soroban_nested_depth3.xdr.b64", "soroban-defi-standard", 0, "PASS")

    # 5. CAP-85 + deploy: blocked across treasury-strict, soroban-defi-standard, ci-release-gate, and soroban-cap85-governed
    assert_case(bin_path, repo_root, "deploy_cap85 vs treasury-strict", "attack_soroban_deploy_cap85.xdr.b64", "treasury-strict", 2, "BLOCK", ["SC-SOROBAN-004", "SC-CAP85-001"])
    assert_case(bin_path, repo_root, "deploy_cap85 vs ci-release-gate", "attack_soroban_deploy_cap85.xdr.b64", "ci-release-gate", 2, "BLOCK", ["SC-SOROBAN-004", "SC-CAP85-001"])
    assert_case(bin_path, repo_root, "deploy_cap85 vs soroban-cap85-governed (offline fail-closed)", "attack_soroban_deploy_cap85.xdr.b64", "soroban-cap85-governed", 2, "BLOCK", ["SC-CAP85-001"])
    assert_case(bin_path, repo_root, "clean_soroban vs soroban-cap85-governed", "clean_soroban_invoke.xdr.b64", "soroban-cap85-governed", 0, "PASS")

    # 6. CAP-84 W... muxed contract: blocked by treasury-strict; warn on soroban-defi-standard (0 normal, 2 with --fail-on-warn)
    assert_case(bin_path, repo_root, "cap84 vs treasury-strict", "attack_cap84_muxed.xdr.b64", "treasury-strict", 2, "BLOCK", ["SC-CAP84-001"])
    assert_case(bin_path, repo_root, "cap84 vs soroban-defi-standard (no fail-on-warn)", "attack_cap84_muxed.xdr.b64", "soroban-defi-standard", 0, "PASS", ["SC-CAP84-001"])
    assert_case(bin_path, repo_root, "cap84 vs soroban-defi-standard (--fail-on-warn)", "attack_cap84_muxed.xdr.b64", "soroban-defi-standard", 2, "BLOCK", ["SC-CAP84-001"], extra_args=["--fail-on-warn"])

    # 7. Network-pinned packs: omitted -> exit 3; mismatch -> exit 2 (SC-POLICY-001); match -> exit 0
    assert_case(bin_path, repo_root, "mainnet pin omitted network", "clean_classic_bounded.xdr.b64", "treasury-strict-mainnet", 3)
    assert_case(bin_path, repo_root, "mainnet pin mismatched network", "clean_classic_bounded.xdr.b64", "treasury-strict-mainnet", 2, "BLOCK", ["SC-POLICY-001"], extra_args=["--network", "testnet"])
    assert_case(bin_path, repo_root, "mainnet pin matching network", "clean_classic_bounded.xdr.b64", "treasury-strict-mainnet", 0, "PASS", extra_args=["--network", "mainnet"])

    assert_case(bin_path, repo_root, "testnet pin omitted network", "clean_classic_bounded.xdr.b64", "treasury-strict-testnet", 3)
    assert_case(bin_path, repo_root, "testnet pin mismatched network", "clean_classic_bounded.xdr.b64", "treasury-strict-testnet", 2, "BLOCK", ["SC-POLICY-001"], extra_args=["--network", "mainnet"])
    assert_case(bin_path, repo_root, "testnet pin matching network", "clean_classic_bounded.xdr.b64", "treasury-strict-testnet", 0, "PASS", extra_args=["--network", "testnet"])

    # 8. SARIF 2.1.0 validation on representative pass and block runs
    for label, fx, exp_rc in [("pass", "clean_classic_bounded.xdr.b64", 0), ("block", "attack_account_merge.xdr.b64", 2)]:
        rc, sarif_out, err = run_check(
            bin_path,
            repo_root / "fixtures" / fx,
            repo_root / "packs" / "treasury-strict" / "policy.toml",
            fmt="sarif",
        )
        assert rc == exp_rc, f"SARIF {label} expected rc={exp_rc}, got {rc}: {err}"
        sarif = json.loads(sarif_out)
        assert sarif["version"] == "2.1.0"
        print(f"OK sarif ({label}): results={len(sarif['runs'][0]['results'])}")

    # 9. Protocol 30 packs: soroban-upgrade-governed & classic-issuer-strict
    assert_case(
        bin_path,
        repo_root,
        "soroban_ttl_restore vs soroban-upgrade-governed",
        "attack_soroban_ttl_restore.xdr.b64",
        "soroban-upgrade-governed",
        2,
        "BLOCK",
        ["SC-SOROBAN-TTL-001", "SC-SOROBAN-TTL-003"],
    )
    assert_case(
        bin_path,
        repo_root,
        "clean_soroban vs soroban-upgrade-governed (offline fail-closed WASM)",
        "clean_soroban_invoke.xdr.b64",
        "soroban-upgrade-governed",
        2,
        "BLOCK",
        ["SC-SOROBAN-WASM-004"],
    )
    assert_case(
        bin_path,
        repo_root,
        "classic_issuer_flags vs classic-issuer-strict",
        "attack_classic_issuer_flags.xdr.b64",
        "classic-issuer-strict",
        2,
        "BLOCK",
        ["SC-CLASSIC-ISSUER-004"],
    )
    assert_case(
        bin_path,
        repo_root,
        "clean_classic vs classic-issuer-strict",
        "clean_classic_bounded.xdr.b64",
        "classic-issuer-strict",
        0,
        "PASS",
    )

    # 10. Offline diff regression fixture pairs (JSON + SARIF 2.1.0)
    verify_diff_fixtures(bin_path, repo_root)

    print("ALL_PACK_VERIFICATION_CHECKS_PASSED")


if __name__ == "__main__":
    main()
