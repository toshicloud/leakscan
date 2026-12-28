"""The git-object rules, CLI output, text mode, and survivor proofs for leakscan.

The git-object rules (I, Z, R, P's gitlink, range, prepush, a branch push, the floor) run the scanner's command
line, each plant with its twin.
"""

import json
import subprocess

import pytest
from _leakscan_helpers import (
    FORGED,
    GPGSIG,
    SEED,
    STANDINS,
    cli,
    forged_merge,
    found,
    make_rules_dir,
    make_seed,
    push,
    raw_commit,
    remote_with,
    sha,
    taking_main,
    web_merge,
)


@pytest.fixture
def rules_dir(tmp_path):
    return make_rules_dir(tmp_path)

@pytest.fixture
def seed(tmp_path):
    return make_seed(tmp_path)


def test_rule_i_a_foreign_committer_fails(seed, rules_dir):
    seed.git("-c", "user.name=other", "-c", "user.email=other@example.com", "commit", "-q", "--allow-empty", "-m", "x")
    assert found(cli("seed", seed.path, rules_dir, SEED), "I", "other <other@example.com>")


def test_rule_i_twin_own_commits_and_a_web_merge_pass(seed, rules_dir):
    assert cli("seed", seed.path, rules_dir, SEED)[0] == 0
    web_merge(seed)
    assert cli("seed", seed.path, rules_dir, "-")[0] == 0


def test_rule_i_githubs_committer_off_a_web_merge_fails(seed, rules_dir):
    raw_commit(seed, "GitHub <noreply@github.com>", [seed.second], True, "fix: looks like a web merge")
    assert found(cli("seed", seed.path, rules_dir, SEED), "I", "1 parent(s)")


def test_rule_i_a_merge_with_no_signature_fails(seed, rules_dir):
    web_merge(seed, sig=False)
    assert found(cli("seed", seed.path, rules_dir, SEED), "I", "no gpgsig")


def test_rule_i_a_signature_on_an_own_commit_fails(seed, rules_dir):
    raw_commit(seed, SEED, [seed.second], True, "fix: signed by hand")
    assert found(cli("seed", seed.path, rules_dir, SEED), "I", "gpgsig")


def test_rule_i_a_web_merge_by_another_author_fails(seed, rules_dir):
    web_merge(seed, author="other <other@example.com>")
    assert found(cli("seed", seed.path, rules_dir, SEED), "I", "other <")


def test_rule_z_a_local_zone_fails(seed, rules_dir):
    raw_commit(seed, SEED, [seed.second], False, "docs: local clock", zone="+0100")
    assert found(cli("seed", seed.path, rules_dir, SEED), "Z", "+0100")


def test_rule_z_a_web_merges_zone_fails_unless_accepted(seed, rules_dir):
    web_merge(seed, zone="+0100")
    assert found(cli("seed", seed.path, rules_dir, SEED), "Z", "web merge committer date")
    # GPGSIG is a stand-in, no signature GitHub's key made: the switch now accepts only a verified one (the pass half
    # is test_merge_zone_real_github_merges_pass_only_with_the_switch, on GitHub's real merges)
    assert found(cli("seed", seed.path, rules_dir, SEED, "--accept-merge-zone"), "Z", "does not verify")


def test_rule_z_a_web_merges_author_zone_alone_fails(seed, rules_dir):
    web_merge(seed, author_zone="+0100")
    assert found(cli("seed", seed.path, rules_dir, SEED), "Z", "web merge author date")


def test_rule_z_twin_accepting_the_zone_keeps_own_commits_utc(seed, rules_dir):
    raw_commit(seed, SEED, [seed.second], False, "docs: local clock", zone="+0100")
    assert found(cli("seed", seed.path, rules_dir, SEED, "--accept-merge-zone"), "Z", "+0100")
    raw_commit(seed, SEED, [seed.second], False, "docs: utc clock")
    assert cli("seed", seed.path, rules_dir, SEED, "--accept-merge-zone")[0] == 0


def test_rule_z_accepting_the_zone_a_merge_not_made_by_github_fails(seed, rules_dir):
    raw_commit(seed, SEED, [seed.second, seed.first], False, "Merge branch 'side'", zone="+0100")
    assert found(cli("seed", seed.path, rules_dir, SEED, "--accept-merge-zone"), "Z", "committer date\t+0100")


def test_rule_z_accepting_the_zone_an_unsigned_github_merge_fails(seed, rules_dir):
    web_merge(seed, zone="+0100", sig=False)
    assert found(cli("seed", seed.path, rules_dir, SEED, "--accept-merge-zone"), "Z", "committer date\t+0100")


def test_rule_i_accepting_the_zone_a_github_merge_by_another_author_fails(seed, rules_dir):
    web_merge(seed, zone="+0100", author="other <other@example.com>")
    assert found(cli("seed", seed.path, rules_dir, SEED, "--accept-merge-zone"), "I", "other <")


def test_prepush_remote_a_branch_taking_main_passes(seed, rules_dir, tmp_path):
    remote, own = taking_main(seed, tmp_path)
    assert cli("prepush", seed.path, rules_dir, SEED, "--remote", remote, stdin=push(own, seed.second))[0] == 0


def test_prepush_remote_twin_an_own_commit_at_0100_on_top_fails(seed, rules_dir, tmp_path):
    remote, own = taking_main(seed, tmp_path)
    tip = raw_commit(seed, SEED, [own], False, "fix: local clock", zone="+0100")
    assert found(cli("prepush", seed.path, rules_dir, SEED, "--remote", remote, stdin=push(tip, seed.second)),
                 "Z", "committer date\t+0100")


@pytest.mark.parametrize("sig", sorted(FORGED))
def test_prepush_remote_a_forged_github_merge_in_the_push_fails(seed, rules_dir, tmp_path, sig):
    # forged signatures and a well-formed signature copied by hand: none is exempt
    remote = remote_with(seed, tmp_path, seed.second, seed.second)
    tip = forged_merge(seed, FORGED[sig], [seed.second, seed.first])
    assert found(cli("prepush", seed.path, rules_dir, SEED, "--remote", remote, stdin=push(tip, seed.second)),
                 "Z", "web merge committer date\t+0100")


def test_prepush_remote_a_moved_local_main_exempts_nothing(seed, rules_dir, tmp_path):
    remote = remote_with(seed, tmp_path, seed.second, seed.second)
    forged = forged_merge(seed, GPGSIG, [seed.second, seed.first])
    seed.git("update-ref", "refs/remotes/origin/main", forged)  # a local main ref the remote doesn't have
    tip = raw_commit(seed, SEED, [seed.second, forged], False, "Merge main into feat")
    assert found(cli("prepush", seed.path, rules_dir, SEED, "--remote", remote, stdin=push(tip, seed.second)),
                 "Z", "web merge committer date\t+0100")


def test_prepush_remote_a_main_this_clone_lacks_is_refused(seed, rules_dir, tmp_path):
    remote = remote_with(seed, tmp_path, seed.second, seed.second)
    other = tmp_path / "other"
    subprocess.run(["git", "clone", "-q", "-b", "main", str(remote), str(other)], check=True)
    subprocess.run(["git", "-C", str(other), "-c", "user.name=x", "-c", "user.email=x@example.com", "commit", "-q",
                    "--allow-empty", "-m", "x"], check=True)
    subprocess.run(["git", "-C", str(other), "push", "-q", "origin", "HEAD:main"], check=True)
    assert found(cli("prepush", seed.path, rules_dir, SEED, "--remote", remote, stdin=push(seed.second, seed.second)),
                 "R", "isn't in this clone")


def test_rule_r_a_second_branch_or_a_tag_fails(seed, rules_dir):
    seed.git("branch", "-q", "wip")
    assert found(cli("seed", seed.path, rules_dir, SEED), "R", "refs/heads/wip")
    seed.git("branch", "-q", "-D", "wip")
    seed.git("tag", "-a", "v0.0.0", "-m", "tag text")
    assert found(cli("seed", seed.path, rules_dir, SEED), "R", "refs/tags")


def test_rule_r_range_a_rewrite_fails_and_its_twin_passes(seed, rules_dir):
    assert cli("range", seed.path, rules_dir, SEED, seed.first, seed.second)[0] == 0
    seed.git("reset", "-q", "--hard", seed.first)
    seed.write("src/tui.rs", "fn draw() { other() }\n")
    rewritten = seed.commit("feat: redraw, rewritten")
    assert found(cli("range", seed.path, rules_dir, SEED, seed.second, rewritten), "R", "rewritten")


def test_range_a_hit_a_later_commit_removes_is_found(seed, rules_dir):
    # a range reads every blob it adds, not the net diff
    seed.write("src/tui.rs", "// built on /home/marnox/dev\n")
    seed.commit("feat: c")
    seed.write("src/tui.rs", "fn draw() { redraw() }\n")
    last = seed.commit("fix: drop c")
    assert seed.git("diff", "--stat", seed.second, last) == ""
    assert found(cli("range", seed.path, rules_dir, SEED, seed.second, last), "privpath", "src/tui.rs")


def test_prepush_only_main_and_its_twin(seed, rules_dir):
    z = "0" * 40
    ok = f"refs/heads/main {seed.second} refs/heads/main {seed.first}\n"
    assert cli("prepush", seed.path, rules_dir, SEED, stdin=ok)[0] == 0
    assert found(cli("prepush", seed.path, rules_dir, SEED, stdin=f"refs/tags/v1 {seed.second} refs/tags/v1 {z}\n"),
                 "R", "refs/tags/v1")
    assert found(cli("prepush", seed.path, rules_dir, SEED, stdin=f"(delete) {z} refs/heads/main {seed.second}\n"),
                 "R", "never a tag or a delete")


def test_prepush_a_branch_name_is_scanned(seed, rules_dir):
    z = "0" * 40
    clean = f"refs/heads/feat-tui-scroll {seed.second} refs/heads/feat-tui-scroll {z}\n"
    assert cli("prepush", seed.path, rules_dir, SEED, "--branches", seed.first, stdin=clean)[0] == 0
    planted = f"refs/heads/f/plinker-notes {seed.second} refs/heads/f/plinker-notes {z}\n"
    assert found(cli("prepush", seed.path, rules_dir, SEED, "--branches", seed.first, stdin=planted),
                 "internal", "branch name")


def test_rule_h_a_message_holding_a_listed_digest_fails(seed, rules_dir):
    seed.git("commit", "-q", "--allow-empty", "-m", f"chore: names\n\n{STANDINS[0]['sha256']}")
    assert found(cli("seed", seed.path, rules_dir, SEED), "H", "message")


def test_rule_p_a_gitlink_in_the_seed_fails(seed, rules_dir):
    seed.git("update-index", "--add", "--cacheinfo", f"160000,{seed.first},vendor/sub")
    seed.git("commit", "-q", "-m", "chore: a submodule")
    assert found(cli("seed", seed.path, rules_dir, SEED), "P", "vendor/sub")


@pytest.mark.parametrize("short", ["qx", "qxv"])
def test_the_floor_refuses_an_entry_under_4_characters(rules_dir, short):
    entry = {"family": "internal", "kind": "word", "label": "an internal role", "length": len(short),
             "sha256": sha(short)}
    (rules_dir / "private.json").write_text(json.dumps([*STANDINS, entry]))
    code, _, err = cli("text", rules_dir, "floor", stdin="x")
    assert code != 0 and "under 4 characters" in err


def test_the_floor_twin_loads_the_stand_ins(rules_dir):
    entry = {"family": "internal", "kind": "word", "label": "an internal role", "length": 4, "sha256": sha("qxvz")}
    (rules_dir / "private.json").write_text(json.dumps([*STANDINS, entry]))
    assert cli("text", rules_dir, "floor", stdin="x")[0] == 0


def test_print_a_cli_hits_label_never_the_token(rules_dir):
    # `print: CLI prints the token`: without --show a private hit's line holds its label, never the token
    code, lines, _ = cli("text", rules_dir, "branch", stdin="ask plinker now")
    text = ["\t".join(line) for line in lines]
    assert code == 1 and any(line.startswith("internal\t") and "an internal role" in line for line in text)
    assert not any("plinker" in line for line in text)


def test_print_a_cli_twin_show_prints_the_token(rules_dir):
    # its twin: --show is the flag that prints each match
    code, lines, _ = cli("text", rules_dir, "branch", "--show", stdin="ask plinker now")
    assert code == 1 and any("an internal role = plinker" in "\t".join(line) for line in lines)


def test_print_a_tree_hit_label_never_the_token(rules_dir):
    # a private.json hit's finding holds its label, never the text it matched
    code, lines, _ = cli("text", rules_dir, "src/a.md", stdin="see the Brindlecoves repo\n")
    text = " | ".join("\t".join(line) for line in lines)
    assert code == 1 and "a private repository" in text
    assert "brindlecove" not in text.lower()


def test_print_a_tree_twin_a_shape_prints_its_match(rules_dir):
    code, lines, _ = cli("text", rules_dir, "src/a.md", stdin="// see 05 \u00a72\n")
    text = " | ".join("\t".join(line) for line in lines)
    assert code == 1 and "section" in text and "\u00a7" in text


def test_text_mode_scans_the_text(rules_dir):
    # `text: CLI text not scanned`: text mode's own scan of a branch name or a PR text
    assert found(cli("text", rules_dir, "branch", stdin="f/plinker-notes"), "internal", "f/plinker-notes")


def test_text_mode_twin_a_clean_text_passes(rules_dir):
    assert cli("text", rules_dir, "branch", stdin="fix(tui): keep the cursor")[0] == 0


def test_rule_r_a_commit_only_a_detached_head_reaches_fails(seed, rules_dir):
    # `R rev-list --all not checked`: rev-list main misses the commit only a detached HEAD reaches
    seed.git("checkout", "-q", "--detach", seed.first)
    seed.git("commit", "-q", "--allow-empty", "-m", "chore: off main")
    assert found(cli("seed", seed.path, rules_dir, SEED), "R", "rev-list")


def test_rule_r_twin_a_detached_head_at_main_passes(seed, rules_dir):
    seed.git("checkout", "-q", "--detach", seed.second)
    assert cli("seed", seed.path, rules_dir, SEED)[0] == 0


def gpgsig_merge(seed, extra):
    """A web merge as raw_commit writes one, with `extra` a continuation line inside its gpgsig block: rule I
    scans that text only on the merge commit it allows."""
    sig = GPGSIG.replace(" -----END PGP SIGNATURE-----", f" {extra}\n -----END PGP SIGNATURE-----")
    tree = seed.git("rev-parse", "HEAD^{tree}")
    text = (f"tree {tree}\nparent {seed.second}\nparent {seed.first}\n"
            f"author {SEED} 1795108446 +0000\ncommitter GitHub <noreply@github.com> 1795108446 +0000\n"
            f"{sig}\nMerge pull request #3 from acme/feat-tui-scroll\n")
    out = subprocess.run(["git", "-C", str(seed.path), "hash-object", "-t", "commit", "-w", "--stdin"],
                         input=text.encode(), capture_output=True, check=True)
    sha_ = out.stdout.decode().strip()
    seed.git("update-ref", "refs/heads/main", sha_)
    return sha_


def test_rule_i_a_token_in_a_web_merges_gpgsig_fails(seed, rules_dir):
    # `I gpgsig text not scanned`: a stand-in inside the signature block the rule allows
    gpgsig_merge(seed, "plinker")
    assert found(cli("seed", seed.path, rules_dir, SEED), "internal", "gpgsig")


def test_rule_i_twin_a_web_merges_plain_gpgsig_passes(seed, rules_dir):
    gpgsig_merge(seed, "standin standin standin")
    assert cli("seed", seed.path, rules_dir, SEED)[0] == 0


def test_rule_p_a_token_in_a_commit_path_fails_in_seed_and_range(seed, rules_dir):
    # `P commit paths not scanned`: the path itself, in seed mode and in a range
    seed.write("src/plinker-notes/x.txt", "ok\n")
    last = seed.commit("feat: notes")
    assert found(cli("seed", seed.path, rules_dir, SEED), "internal", "path src/plinker-notes")
    assert found(cli("range", seed.path, rules_dir, SEED, seed.second, last), "internal", "path src/plinker-notes")


def test_rule_p_twin_a_clean_commit_path_passes_in_seed_and_range(seed, rules_dir):
    seed.write("src/notes/x.txt", "ok\n")
    last = seed.commit("feat: notes")
    assert cli("seed", seed.path, rules_dir, SEED)[0] == 0
    assert cli("range", seed.path, rules_dir, SEED, seed.second, last)[0] == 0


def test_stale_a_cli_seed_mode_reports_an_unused_row(seed, rules_dir):
    # `stale: CLI never stale`: seed mode exits 1 on an allow row no hit uses
    (rules_dir / "allow.tsv").write_text("email\tsrc/tui.rs\tnobody@mail.example\n")
    assert found(cli("seed", seed.path, rules_dir, SEED), "stale-allow", "src/tui.rs")


def test_stale_a_cli_twin_a_used_row_passes(seed, rules_dir):
    (rules_dir / "allow.tsv").write_text("email\tsrc/contact.txt\tfoo@example.com\n")
    seed.write("src/contact.txt", "example: foo@example.com\n")
    seed.commit("docs: contact")
    assert cli("seed", seed.path, rules_dir, SEED)[0] == 0
