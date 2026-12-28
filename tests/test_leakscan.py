"""Scope proofs for the tree scanner, in temporary repositories.

For each history, the scoped scan runs at every commit against the commit before it, and the whole-tree scan
at every commit; at each step the scoped hits and stale rows are the whole tree's less those the step before
already had where nothing changed (equal when the step before is clean), and the scoped scan of the whole push
(the first commit to the last) equals the whole-tree scan at the last. Each history has a plant, whose last
commit holds a hit or a stale row, and a twin that must come out clean.
"""

import json

import pytest
from _leakscan_helpers import (
    ALLOW,
    BASE_FILES,
    PATTERNS,
    STANDINS,
    Scan,
    base_rev,
    digests_outside,
    kinds,
    leakscan,
    make_repo,
    proves_scope,
    scan_workspace,
    sha,
)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return make_repo(tmp_path, monkeypatch)


def test_scope_rename_of_a_file_holding_a_hit(repo):
    repo.git("mv", "app/contracts/a.proto", "app/src/a.proto")
    full, push = proves_scope(repo, [repo.base, repo.commit("refactor: move a.proto")])
    assert kinds(full) == [("internal", "src/a.proto:2")]
    assert full.stale == {("internal", "contracts/*", "the zorvane")}
    assert "changed" in push.how and push.scanned < push.total


def test_scope_rename_twin_inside_the_row(repo):
    repo.git("mv", "app/contracts/a.proto", "app/contracts/b.proto")
    full, push = proves_scope(repo, [repo.base, repo.commit("refactor: rename")])
    assert full.clean and push.scanned == 1


def test_scope_rename_of_a_cited_file(repo):
    # rule D: the unchanged file's cite now names no path of the tree
    repo.git("mv", "app/contracts/data/list.json", "app/contracts/data/lists.json")
    full, _ = proves_scope(repo, [repo.base, repo.commit("refactor: rename the list")])
    assert sorted((k, w, m) for k, w, m in full.hits) == [("D", "src/cite.rs:1", "contracts/data/list.json")]


def test_scope_rename_of_a_cited_file_twin_with_its_cite(repo):
    repo.git("mv", "app/contracts/data/list.json", "app/contracts/data/lists.json")
    repo.write("app/src/cite.rs", "// the list is contracts/data/lists.json\n")
    full, _ = proves_scope(repo, [repo.base, repo.commit("refactor: rename the list")])
    assert full.clean


def test_scope_delete_then_re_add_with_a_hit(repo):
    repo.git("rm", "-q", "app/src/gate_table.rs")
    gone = repo.commit("refactor: drop the table")
    repo.write("app/src/gate_table.rs", 'let rows = [\n    ("10.0.0.1", false),\n    ("100.64.0.1", false),\n];\n')
    full, _ = proves_scope(repo, [repo.base, gone, repo.commit("feat: the table again")])
    assert kinds(full) == [("privpath", "src/gate_table.rs:3")]
    assert full.stale == {("privpath", "src/gate_table.rs:2", "100.64.0.1")}
    repo.git("checkout", "-q", gone)
    assert Scan(repo, repo.base).stale == {("privpath", "src/gate_table.rs:2", "100.64.0.1")}


def test_scope_delete_then_re_add_twin_the_same_file(repo):
    repo.git("rm", "-q", "app/src/gate_table.rs")
    gone = repo.commit("refactor: drop the table")
    repo.write("app/src/gate_table.rs", BASE_FILES["app/src/gate_table.rs"])
    full, _ = proves_scope(repo, [repo.base, gone, repo.commit("feat: the table again")])
    assert full.clean


def test_scope_mode_only_change_after_a_hit(repo):
    # the step before is dirty: the mode change rescans nothing, and the push from the clean base finds the hit
    repo.write("app/src/tui.rs", "fn draw() {}\n// built on /home/marnox/dev\n")
    leak = repo.commit("feat: draw")
    repo.git("update-index", "--chmod=+x", "app/src/tui.rs")
    (repo.path / "app/src/tui.rs").chmod(0o755)
    full, push = proves_scope(repo, [repo.base, leak, repo.commit("chore: executable")])
    assert ("privpath", "src/tui.rs:2") in kinds(full) and ("internal", "src/tui.rs:2") in kinds(full)
    repo.git("checkout", "-q", "main")
    assert Scan(repo, leak).scanned == 0


def test_scope_mode_only_change_twin(repo):
    repo.git("update-index", "--chmod=+x", "app/src/prompt-base.md")
    (repo.path / "app/src/prompt-base.md").chmod(0o755)
    full, push = proves_scope(repo, [repo.base, repo.commit("chore: executable")])
    assert full.clean and push.scanned == 0


def test_scope_several_commits_an_early_hit_moved_later(repo):
    repo.write("app/src/tui.rs", "fn draw() {}\n// see 05 §2\n")
    early = repo.commit("feat: cite")
    repo.write("app/src/tui.rs", "fn draw() {}\n")
    repo.write("app/src/other.rs", "fn x() {}\n\n// see 05 §2\n")
    full, _ = proves_scope(repo, [repo.base, early, repo.commit("refactor: move the cite")])
    assert kinds(full) == [("section", "src/other.rs:3")]


def test_scope_several_commits_twin_a_hit_added_then_removed(repo):
    repo.write("app/src/tui.rs", "fn draw() {}\n// see 05 §2\n")
    early = repo.commit("feat: cite")
    repo.write("app/src/tui.rs", "fn draw() {}\n")
    full, push = proves_scope(repo, [repo.base, early, repo.commit("fix: drop the cite")])
    assert full.clean and push.clean


def merge_with(repo, side_text):
    repo.git("checkout", "-q", "-b", "side")
    repo.write("app/src/side.rs", side_text)
    repo.commit("feat: side")
    repo.git("checkout", "-q", "main")
    repo.write("app/src/tui.rs", "fn draw() { redraw() }\n")
    main1 = repo.commit("feat: redraw")
    repo.git("merge", "-q", "--no-ff", "-m", "Merge branch side", "side")
    merge = repo.git("rev-parse", "HEAD")
    assert repo.git("rev-list", "--parents", "-n1", merge).count(" ") == 2
    return [repo.base, main1, merge]


def test_scope_a_merge_bringing_a_hit_from_a_side_branch(repo):
    full, _ = proves_scope(repo, merge_with(repo, "// fixed at M0a\n"))
    assert kinds(full) == [("milestone", "src/side.rs:1")]


def test_scope_a_merge_twin_a_clean_side_branch(repo):
    full, _ = proves_scope(repo, merge_with(repo, "// fixed at the first release\n"))
    assert full.clean


def test_scope_an_allow_row_change_makes_its_line_stale(repo):
    # a rule change: the whole tree, so the hit the old row excused comes back and the new row is stale
    repo.write("rules/allow.tsv", ALLOW.replace("src/gate_table.rs:2", "src/gate_table.rs:3"))
    full, push = proves_scope(repo, [repo.base, repo.commit("chore: move the row")])
    assert kinds(full) == [("privpath", "src/gate_table.rs:2")]
    assert full.stale == {("privpath", "src/gate_table.rs:3", "100.64.0.1")}
    assert "whole tree" in push.how and "rules/allow.tsv" in push.how


def test_scope_an_allow_row_change_twin(repo):
    repo.write("rules/allow.tsv", ALLOW + "# a note\n")
    full, push = proves_scope(repo, [repo.base, repo.commit("chore: a note")])
    assert full.clean and "whole tree" in push.how


def test_scope_an_edit_moves_an_exact_rows_line(repo):
    # an exact row on a changed file is checked again: the address is now on line 3
    repo.write("app/src/gate_table.rs", 'let rows = [\n    ("10.0.0.1", true),\n    ("100.64.0.1", false),\n];\n')
    full, push = proves_scope(repo, [repo.base, repo.commit("feat: a row")])
    assert kinds(full) == [("privpath", "src/gate_table.rs:3")]
    assert full.stale == {("privpath", "src/gate_table.rs:2", "100.64.0.1")}
    assert "changed" in push.how


def test_scope_an_edit_below_an_exact_row_twin(repo):
    repo.write("app/src/gate_table.rs", BASE_FILES["app/src/gate_table.rs"] + "// the table ends\n")
    full, _ = proves_scope(repo, [repo.base, repo.commit("docs: the table")])
    assert full.clean


def test_scope_a_glob_rows_only_user_changes(repo):
    # a hashed row, glob kernel/*: the edit drops the only use, and no other file it applies to has one
    repo.write("app/kernel/k.rs", "// a loop runs here\n")
    full, push = proves_scope(repo, [repo.base, repo.commit("refactor: k")])
    assert full.stale == {("internal", "kernel/*", f"sha256:{sha('plinker')}")} and not full.hits
    assert "changed" in push.how


def test_scope_a_glob_row_twin_used_by_an_unchanged_file(repo):
    # the edit is to another file the row applies to: the row is looked for, and found, in the unchanged one
    repo.write("app/kernel/k2.rs", "fn step() { tick() }\n")
    full, push = proves_scope(repo, [repo.base, repo.commit("feat: tick")])
    assert full.clean and push.scanned == 1


def test_scope_a_glob_row_twin_used_by_an_unchanged_path(repo):
    # the row excuses a word in a file's path, not its text: the other paths it applies to are read too
    repo.write("app/guides/other.md", "# other, again\n")
    full, _ = proves_scope(repo, [repo.base, repo.commit("docs: other")])
    assert full.clean


def test_scope_a_glob_rows_only_user_deleted(repo):
    repo.git("rm", "-q", "app/NOTICES/third-party.txt")
    full, _ = proves_scope(repo, [repo.base, repo.commit("chore: drop the notice")])
    assert full.stale == {("product", "NOTICES/*", "OpenCode")} and not full.hits


def test_scope_a_rule_change_reads_the_whole_tree(repo):
    # the new shape finds a line of a file no commit touched
    repo.write("rules/patterns.tsv", PATTERNS + "internal\tsession_move\n")
    full, push = proves_scope(repo, [repo.base, repo.commit("feat: a shape")])
    assert kinds(full) == [("internal", "src/prompt-base.md:3")]
    assert "whole tree" in push.how and push.scanned == push.total


def test_scope_a_rule_change_twin(repo):
    repo.write("rules/patterns.tsv", PATTERNS + "# a note\n")
    full, push = proves_scope(repo, [repo.base, repo.commit("docs: a note")])
    assert full.clean and "whole tree" in push.how


def test_scope_a_scanner_change_reads_the_whole_tree(repo):
    repo.write("src/leakscan/scanner.py", "# the scanner\n")
    repo.commit("feat: the scanner")
    assert "whole tree" in Scan(repo, repo.base).how


def test_scope_a_copy_joins_an_unchanged_files_blob(repo):
    # equal files share one scan, placed at the first path and excused only when every path is
    repo.write("app/src/a-copy.proto", BASE_FILES["app/contracts/a.proto"])
    full, _ = proves_scope(repo, [repo.base, repo.commit("feat: a copy")])
    assert kinds(full) == [("internal", "contracts/a.proto:2")]


def test_scope_a_copy_twin_inside_the_row(repo):
    repo.write("app/contracts/a-copy.proto", BASE_FILES["app/contracts/a.proto"])
    full, _ = proves_scope(repo, [repo.base, repo.commit("feat: a copy")])
    assert full.clean


def test_scope_a_file_leaves_the_blob_it_shared(repo):
    # the step before is dirty: two equal files hold a hit, placed at the first; the first changes, so the
    # other's hit is placed at it now, and the scoped scan reads it again
    repo.write("app/src/a1.rs", "// see 05 §2\n")
    repo.write("app/src/a2.rs", "// see 05 §2\n")
    dirty = repo.commit("feat: two cites")
    repo.write("app/src/a1.rs", "fn a() {}\n")
    full, _ = proves_scope(repo, [repo.base, dirty, repo.commit("fix: one cite")])
    assert kinds(full) == [("section", "src/a2.rs:1")]


def test_scope_a_file_leaves_the_blob_twin(repo):
    repo.write("app/src/a1.rs", "fn a() {}\n")
    repo.write("app/src/a2.rs", "fn a() {}\n")
    two = repo.commit("feat: two files")
    repo.write("app/src/a1.rs", "fn b() {}\n")
    full, _ = proves_scope(repo, [repo.base, two, repo.commit("feat: b")])
    assert full.clean


def test_scope_a_new_folder_holding_a_hit(repo):
    # rule P reads the folder's path as well as the file's
    repo.write("app/src/plinker-notes/x.txt", "ok\n")
    full, _ = proves_scope(repo, [repo.base, repo.commit("feat: notes")])
    assert kinds(full) == [("internal", "path src/plinker-notes"), ("internal", "path src/plinker-notes/x.txt")]


def test_scope_a_new_folder_twin(repo):
    repo.write("app/src/thread-notes/x.txt", "ok\n")
    full, _ = proves_scope(repo, [repo.base, repo.commit("feat: notes")])
    assert full.clean


def split_name_history(repo, other):
    # a row's match `the zorvane` used by an unchanged file that writes it with a hyphen, then the other user drops it
    repo.write("app/contracts/c.proto", other)
    both = repo.commit("feat: c")
    repo.write("app/contracts/a.proto", 'syntax = "proto3";\n')
    return proves_scope(repo, [both, repo.commit("refactor: a")])[0]


def test_scope_a_glob_row_found_by_a_split_name_twin(repo):
    assert split_name_history(repo, "// so does the-zorvane\n").clean


def test_scope_a_glob_row_with_no_split_name_left(repo):
    assert split_name_history(repo, "// so does the-zorvan\n").stale == {("internal", "contracts/*", "the zorvane")}


def test_scope_an_untracked_file_is_read(repo):
    repo.write("app/src/new.rs", "// see .notes/sessions/x.md\n")
    repo.write("app/target/out.rs", "// see .notes/sessions/x.md\n")  # ignored: never published
    s = Scan(repo, "HEAD")
    assert kinds(s) == [("privpath", "src/new.rs:1")] and s.scanned == 1


def test_scope_a_base_that_doesnt_read_is_the_whole_tree(repo):
    # never "no changes": the hit in a file no commit since a base touched is found
    repo.write("app/src/tui.rs", "// built on /home/marnox/dev\n")
    repo.commit("feat: draw")
    s = Scan(repo, "0123456789abcdef0123456789abcdef01234567")
    assert "whole tree" in s.how and "doesn't read" in s.how and s.scanned == s.total
    assert ("privpath", "src/tui.rs:1") in kinds(s)
    assert "whole tree" in Scan(repo, None).how


def test_scope_base_head_in_ci_is_the_whole_tree(repo, monkeypatch):
    # a push to main whose before-commit isn't reachable leaves buf breaking comparing main with itself
    repo.write("app/src/tui.rs", "// built on /home/marnox/dev\n")
    repo.commit("feat: draw")
    assert Scan(repo, "HEAD").clean
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    s = Scan(repo, "HEAD")
    assert "HEAD itself" in s.how and ("privpath", "src/tui.rs:1") in kinds(s)


def test_scope_base_is_buf_breakings():
    assert base_rev({}) == "main"
    assert base_rev({"BREAKING_AGAINST": "/w/.git#ref=0a1b2c,subdir=app/contracts/proto"}) == "0a1b2c"
    assert base_rev({"BREAKING_AGAINST": "/w/.git#branch=main,subdir=app/contracts/proto"}) == "main"
    assert base_rev({"BREAKING_AGAINST": "https://example.com/x.git"}) is None


def test_scope_a_gitlink_under_app_fails(repo):
    repo.git("update-index", "--add", "--cacheinfo", f"160000,{repo.base},app/vendor/sub")
    repo.git("commit", "-q", "-m", "chore: a submodule")
    assert ("P", "vendor/sub") in kinds(Scan(repo, repo.base))
    assert ("P", "vendor/sub") in kinds(Scan(repo, None))


def two_prs_then_a_push(repo, b_text):
    """PR A deletes the cited list and its cite, PR B (made before A merged, green on its own merge ref) adds a
    file `b_text`; both merge, and then an unrelated push C. Returns C's scoped scan against the commit before
    it, and C's whole-tree scan."""
    repo.git("checkout", "-q", "-b", "a")
    repo.git("rm", "-q", "app/contracts/data/list.json")
    repo.write("app/src/cite.rs", "// no list\n")
    repo.commit("refactor: drop the list")
    repo.git("checkout", "-q", "-b", "b", repo.base)
    repo.write("app/src/cite3.rs", b_text)
    repo.commit("feat: another reader")
    repo.git("checkout", "-q", "main")
    repo.git("merge", "-q", "--no-ff", "-m", "Merge A", "a")
    repo.git("merge", "-q", "--no-ff", "-m", "Merge B", "b")
    before = repo.git("rev-parse", "HEAD")
    repo.write("app/src/tui.rs", "fn draw() { redraw() }\n")
    repo.commit("feat: redraw")
    return Scan(repo, before), Scan(repo, None)


def test_scope_a_dangling_cite_on_a_red_main_is_found_by_the_next_push(repo):
    # C's base already holds the dangling cite, and C changes no path: rule D still reads every file
    scoped, full = two_prs_then_a_push(repo, "// reads contracts/data/list.json\n")
    assert sorted((k, w, m) for k, w, m in scoped.hits) == [("D", "src/cite3.rs:1", "contracts/data/list.json")]
    assert (scoped.hits, scoped.stale) == (full.hits, full.stale)


def test_scope_a_dangling_cite_twin_b_cites_nothing(repo):
    scoped, full = two_prs_then_a_push(repo, "// reads the list\n")
    assert scoped.clean and full.clean


def eight_readers_then_a_delete(repo, cites):
    """Eight unchanged files each with its own text, then a push that deletes the list (and its first cite) and a
    later push that changes another file; `cites` says whether the eight cite the list. C's scoped scan and its
    whole-tree scan."""
    for i in range(8):
        repo.write(f"app/src/reader{i}.rs", f"// reader {i}" + (" of contracts/data/list.json\n" if cites else "\n"))
    repo.commit("feat: eight readers")
    repo.git("rm", "-q", "app/contracts/data/list.json")
    repo.write("app/src/cite.rs", "// no list\n")
    before = repo.commit("refactor: drop the list")
    repo.write("app/src/tui.rs", "fn draw() { redraw() }\n")
    repo.commit("feat: redraw")
    return Scan(repo, before), Scan(repo, None)


def test_scope_every_unchanged_files_dangling_cite_is_found(repo):
    # rule D's pass reads every unchanged file, not some of them
    scoped, full = eight_readers_then_a_delete(repo, True)
    assert sorted(w for k, w in kinds(scoped) if k == "D") == [f"src/reader{i}.rs:1" for i in range(8)]
    assert (scoped.hits, scoped.stale) == (full.hits, full.stale)


def test_scope_every_unchanged_file_twin_eight_readers_citing_nothing(repo):
    scoped, full = eight_readers_then_a_delete(repo, False)
    assert scoped.clean and full.clean


PACKET_WORD = {"family": "internal", "kind": "upper", "label": "an internal packet word", "length": 8,
               "sha256": sha("zenquoth")}


def rule_file_race(repo, b_text, b_files=()):
    """Rule-file race: PR A lists a new private word, PR B (made before A merged, green on its own merge ref)
    writes `b_text`; both merge, and then an unrelated push C changes another file. `b_files` are more
    (path, text) B writes. Returns the commit before C."""
    repo.git("checkout", "-q", "-b", "a")
    repo.write("rules/private.json", json.dumps([*STANDINS, PACKET_WORD]))
    repo.commit("chore: list the packet word")
    repo.git("checkout", "-q", "-b", "b", repo.base)
    repo.write("app/src/send.rs", b_text)
    for path, text in b_files:
        repo.write(path, text)
    repo.commit("feat: send")
    repo.git("checkout", "-q", "main")
    repo.git("merge", "-q", "--no-ff", "-m", "Merge A", "a")
    repo.git("merge", "-q", "--no-ff", "-m", "Merge B", "b")
    before = repo.git("rev-parse", "HEAD")
    repo.write("app/src/tui.rs", "fn draw() { redraw() }\n")
    repo.commit("feat: redraw")
    return before


def ci(monkeypatch, event):
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_EVENT_NAME", event)
    monkeypatch.setenv("GITHUB_REF", "refs/heads/main" if event == "push" else "refs/pull/1/merge")


def test_scope_a_push_to_main_reads_the_whole_tree_after_a_race(repo, monkeypatch):
    # a red main stays red: the push after the race still reports the new word's hit and the dangling cite
    before = rule_file_race(repo, "// send ZENQUOTH now\n")
    ci(monkeypatch, "push")
    s = Scan(repo, before)
    assert "a push to main" in s.how and s.scanned == s.total
    assert ("internal", "src/send.rs:1") in kinds(s)
    repo.git("checkout", "-q", "-B", "main", repo.base)
    repo.git("branch", "-q", "-D", "a", "b")
    scoped, full = two_prs_then_a_push(repo, "// reads contracts/data/list.json\n")
    assert "a push to main" in scoped.how and ("D", "src/cite3.rs:1") in kinds(scoped)


def outside_after_the_race(repo, monkeypatch, event):
    """Rule H's half of the race: B also writes the new word's digest outside app/. The findings and the files
    looked in on push C's run, a CI run of `event`."""
    before = rule_file_race(repo, "// send now\n", [("workspace/send.md", f"{PACKET_WORD['sha256']}\n")])
    ci(monkeypatch, event)
    rules = leakscan.Rules(repo.path / "rules")
    files = scan_workspace(repo.path, before)
    return digests_outside(rules, files), files


def test_scope_a_push_to_main_reads_every_file_outside_agent_for_a_digest(repo, monkeypatch):
    # C's rule-H half: the digest reached main in an unchanged file; the push still finds it
    found, files = outside_after_the_race(repo, monkeypatch, "push")
    assert found == ["workspace/send.md:1: H: a digest of the private list outside rules/"]
    assert "workspace/notes.md" in files  # every file, not only C's changed ones


def test_scope_a_push_to_main_twin_a_pull_request_looks_only_in_changed_files(repo, monkeypatch):
    found, files = outside_after_the_race(repo, monkeypatch, "pull_request")
    assert found == [] and files == {}  # C changed only app/: no file outside it is looked in


def test_scope_a_push_to_main_twin_a_pull_request_stays_scoped(repo, monkeypatch):
    before = rule_file_race(repo, "// send ZENQUOTH now\n")
    ci(monkeypatch, "pull_request")
    s = Scan(repo, before)
    assert "the paths changed against" in s.how and s.scanned < s.total


def test_scope_a_symlink_under_agent_holding_a_hit_is_read(repo):
    # a symlink under app/ is read as its target's text
    (repo.path / "app/src/notes.md").symlink_to("../marnox-notes")
    full, _ = proves_scope(repo, [repo.base, repo.commit("feat: notes")])
    assert kinds(full) == [("internal", "src/notes.md:1")]


def test_scope_a_symlink_twin_holding_nothing_passes(repo):
    (repo.path / "app/src/notes.md").symlink_to("tui-notes")
    full, _ = proves_scope(repo, [repo.base, repo.commit("feat: notes")])
    assert full.clean


def test_scope_a_private_json_change_reads_every_file_for_a_digest(repo):
    # the new entry's digest sits in an unchanged file outside app/ and outside rules/
    new = {"family": "internal", "kind": "upper", "label": "an internal packet word", "length": 8,
           "sha256": sha("zenquoth")}
    repo.write("workspace/notes.md", f"packet: {new['sha256']}\n")
    base = repo.commit("docs: the packet word")
    repo.write("rules/private.json", json.dumps([*STANDINS, new]))
    repo.commit("chore: the packet word")
    rules = leakscan.Rules(repo.path / "rules")
    out = digests_outside(rules, scan_workspace(repo.path, base))
    assert out == ["workspace/notes.md:1: H: a digest of the private list outside rules/"]


def test_scope_a_private_json_change_twin_holds_no_digest(repo):
    repo.write("workspace/notes.md", "packet: none\n")
    base = repo.commit("docs: the packet word")
    repo.write("rules/private.json", json.dumps([*STANDINS,
               {"family": "internal", "kind": "upper", "label": "an internal packet word", "length": 8,
                "sha256": sha("zenquoth")}]))
    repo.commit("chore: the packet word")
    rules = leakscan.Rules(repo.path / "rules")
    assert digests_outside(rules, scan_workspace(repo.path, base)) == []


def test_scope_a_glob_hashed_rows_only_use_in_mixed_case(repo):
    # the glob hashed row's only use is `PLINKER` in an unchanged file
    repo.write("app/kernel/k.rs", "// a PLINKER runs the loop\n")
    repo.write("app/kernel/k2.rs", "fn step() {}\n")
    one = repo.commit("feat: the loop")
    repo.write("app/kernel/k2.rs", "fn step() { tick() }\n")
    full, push = proves_scope(repo, [one, repo.commit("feat: tick")])
    assert full.clean and push.clean


def test_scope_a_glob_hashed_row_twin_used_in_lower_case(repo):
    repo.write("app/kernel/k2.rs", "fn step() {}\n")
    one = repo.commit("feat: step")
    repo.write("app/kernel/k2.rs", "fn step() { tick() }\n")
    full, push = proves_scope(repo, [one, repo.commit("feat: tick")])
    assert full.clean and push.clean
