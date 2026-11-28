"""Baysöz Labs <baysozlabs@proton.me> — CLI integration tests."""

from __future__ import annotations

import json

from baysoz_groklattice.cli import ADVERSARIAL_CONFIG, CLEAN_CONFIG, main

from ._helpers import check


def test_version_and_help_carry_attribution(capsys: object) -> None:
    check(main(["--version"]) == 0, "version command failed")
    output = capsys.readouterr().out
    check("Baysöz Labs" in output, "version lacks Baysöz Labs")
    check("baysozlabs@proton.me" in output, "version lacks contact email")
    try:
        main(["--help"])
    except SystemExit as exit_status:
        check(exit_status.code == 0, "help command did not exit cleanly")
    help_output = capsys.readouterr().out
    check("Baysöz Labs" in help_output, "help lacks Baysöz Labs")
    check("baysozlabs@proton.me" in help_output, "help lacks contact email")


def test_analyze_clean_config_passes(tmp_path: object, capsys: object) -> None:
    config_path = tmp_path / "clean.json"
    config_path.write_text(json.dumps(CLEAN_CONFIG), encoding="utf-8")
    code = main(["analyze", str(config_path)])
    check(code == 0, f"clean analyze returned {code}")
    output = capsys.readouterr().out
    check("PASS" in output, "clean analyze did not print PASS")
    check("Baysöz Labs" in output, "analyze output lacks attribution")


def test_analyze_adversarial_config_fails_and_writes_sarif(
    tmp_path: object, capsys: object
) -> None:
    config_path = tmp_path / "adversarial.json"
    config_path.write_text(json.dumps(ADVERSARIAL_CONFIG), encoding="utf-8")
    sarif_path = tmp_path / "report.sarif"
    code = main(["analyze", str(config_path), "--sarif", str(sarif_path)])
    check(code == 1, f"adversarial analyze returned {code}")
    capsys.readouterr()
    sarif = json.loads(sarif_path.read_text(encoding="utf-8"))
    check(sarif["version"] == "2.1.0", "SARIF version is wrong")
    check(len(sarif["runs"][0]["results"]) > 0, "SARIF has no findings")
    check(
        sarif["runs"][0]["tool"]["driver"]["organization"]
        == "Baysöz Labs <baysozlabs@proton.me>",
        "SARIF lacks Baysöz Labs attribution",
    )


def test_invalid_json_exits_with_configuration_error(tmp_path: object, capsys: object) -> None:
    config_path = tmp_path / "broken.json"
    config_path.write_text("{not json", encoding="utf-8")
    code = main(["analyze", str(config_path)])
    check(code == 2, f"invalid JSON returned {code}")
    check("baysozlabs@proton.me" in capsys.readouterr().out, "error lacks attribution")


def test_explain_rules_and_self_check(capsys: object) -> None:
    check(main(["explain", "REDOS_NESTED_QUANTIFIER"]) == 0, "explain failed")
    check("Baysöz Labs" in capsys.readouterr().out, "explain lacks attribution")
    check(main(["explain", "NOT_A_RULE"]) == 2, "unknown rule should exit 2")
    capsys.readouterr()
    check(main(["rules"]) == 0, "rules command failed")
    check("REDOS_" in capsys.readouterr().out, "rules output lacks ReDoS rules")
    check(main(["self-check"]) == 0, "self-check failed")
    check("PASS" in capsys.readouterr().out, "self-check did not pass")
