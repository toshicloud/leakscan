"""CLI flags and exit codes, including the neutral defaults and optional rule D."""

import base64

import pytest
from _leakscan_helpers import SEED, Repo, cli, make_rules_dir

from leakscan.cli import CLIError, parse_args


def make_clean_repo(tmp_path, files):
    r = Repo(tmp_path / "w")
    for rel, text in files.items():
        r.write(rel, text)
    base = r.commit("build: initial")
    return r, base


def test_cli_rule_d_is_off_by_default_and_opt_in_by_flag(tmp_path):
    r, _ = make_clean_repo(tmp_path, {"src/cite.txt": "see contracts/data/list.json\n"})
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "patterns.tsv").write_text("")
    (rules_dir / "private.json").write_text("[]")
    (rules_dir / "allow.tsv").write_text("")
    code, lines, _ = cli("seed", r.path, rules_dir, SEED)
    assert code == 0 and lines == []
    code, lines, _ = cli("seed", r.path, rules_dir, SEED, "--contract-prefixes", "contracts/data")
    assert code == 1 and any(row[0] == "D" and "contracts/data/list.json" in row[2] for row in lines)


def test_cli_rule_d_flag_scans_base64_cite(tmp_path):
    encoded = base64.b64encode(b"see contracts/data/list.json").decode()
    r, _ = make_clean_repo(tmp_path, {"src/cite.txt": encoded + "\n"})
    rules_dir = tmp_path / "rules"
    rules_dir.mkdir()
    (rules_dir / "patterns.tsv").write_text("")
    (rules_dir / "private.json").write_text("[]")
    (rules_dir / "allow.tsv").write_text("")
    code, lines, _ = cli("seed", r.path, rules_dir, SEED,
                         "--contract-prefixes", "contracts/data,contracts/schemas")
    assert code == 1 and any(row[0] == "D" and "contracts/data/list.json" in row[2] for row in lines)


def test_cli_allowlist_flag_overrides_rules_dir_allow_tsv(tmp_path):
    r, _ = make_clean_repo(tmp_path, {"src/contact.txt": "example: foo@example.com\n"})
    rules_dir = make_rules_dir(tmp_path)
    (rules_dir / "allow.tsv").write_text("")
    code, lines, _ = cli("seed", r.path, rules_dir, SEED)
    assert code == 1 and any(row[0] == "email" for row in lines)
    allow = tmp_path / "custom-allow.tsv"
    allow.write_text("email\tsrc/contact.txt\tfoo@example.com\n")
    code, lines, _ = cli("seed", r.path, rules_dir, SEED, "--allowlist", allow)
    assert code == 0 and lines == []


def test_cli_invalid_usage_exits_2():
    code, lines, err = cli("bogus")
    assert code == 2 and lines == [] and "usage:" in err


def test_cli_help_exits_0():
    code, lines, err = cli("--help")
    assert code == 0 and any(row[0] == "usage:" for row in lines)



@pytest.mark.parametrize("value", ["", "   "])
def test_cli_rejects_empty_or_whitespace_gpg_key(tmp_path, value):
    rules_dir = make_rules_dir(tmp_path)
    code, lines, err = cli("text", rules_dir, "x", "--gpg-key", value, stdin="")
    assert code == 2 and lines == [] and "--gpg-key" in err


@pytest.mark.parametrize("bad", ["", "xyz", "z" * 40, "a" * 39, "ab cd"])
def test_cli_rejects_invalid_merge_key_id(tmp_path, bad):
    rules_dir = make_rules_dir(tmp_path)
    code, lines, err = cli("text", rules_dir, "x", "--merge-key-id", bad, stdin="")
    assert code == 2 and lines == [] and "--merge-key-id" in err


def test_parse_args_accepts_valid_hex_merge_key_id():
    for good in ("a" * 16, "A1" * 20, "AB" * 32):
        _, opts = parse_args(["--merge-key-id", good, "text", "rules", "label"])
        assert opts["merge_key_id"] == good
    with pytest.raises(CLIError):
        parse_args(["--merge-key-id", "not-hex"])
    with pytest.raises(CLIError):
        parse_args(["--gpg-key", "  "])
