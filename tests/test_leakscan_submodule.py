"""Submodule proofs for the tree scanner: it reads app/'s own repository, never the one gitlink."""

import json
import subprocess

import pytest
from _leakscan_helpers import (
    ALLOW,
    BASE_FILES,
    GPGSIG,
    PATTERNS,
    SEED,
    STANDINS,
    Repo,
    Scan,
    cli,
    forged_merge,
    found,
    kinds,
    leakscan,
    make_repo,
    make_rules_dir,
    make_seed,
    push,
    raw_commit,
)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    return make_repo(tmp_path, monkeypatch)


@pytest.fixture
def rules_dir(tmp_path):
    return make_rules_dir(tmp_path)

@pytest.fixture
def seed(tmp_path):
    return make_seed(tmp_path)


@pytest.fixture
def pinned(tmp_path, monkeypatch):
    """(workspace, app repository): the base tree's app/ files in their own repository, which the workspace
    pins as a submodule at app/; the workspace's first commit is `base`."""
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    sub = Repo(tmp_path / "app-repo")
    for rel, text in BASE_FILES.items():
        if rel.startswith("app/"):
            sub.write(rel[len("app/"):], text)
    sub.commit("feat: the app")
    ws = Repo(tmp_path / "ws")
    for rel, text in BASE_FILES.items():
        if not rel.startswith("app/"):
            ws.write(rel, text)
    ws.write("rules/patterns.tsv", PATTERNS)
    ws.write("rules/private.json", json.dumps(STANDINS))
    ws.write("rules/allow.tsv", ALLOW)
    ws.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub.path), "app")
    ws.base = ws.commit("build: the workspace")
    return ws, sub


def move_pin(ws, sub, rel, text, msg):
    sub.write(rel, text)
    c = sub.commit(msg)
    ws.git("-C", "app", "fetch", "-q", "origin")
    ws.git("-C", "app", "checkout", "-q", c)
    return ws.commit("chore: move app/'s pin")


def test_submodule_a_hit_in_a_pin_move_fails(pinned):
    ws, sub = pinned
    move_pin(ws, sub, "src/tui.rs", "fn draw() {} // ask the marnox\n", "feat: a hit")
    scoped, full = Scan(ws, ws.base), Scan(ws, None)
    assert ("internal", "src/tui.rs:1") in kinds(scoped) and kinds(scoped) == kinds(full)
    assert "changed" in scoped.how and scoped.scanned == 1 and full.total == scoped.total > 1


def test_submodule_twin_a_clean_pin_move_passes(pinned):
    ws, sub = pinned
    move_pin(ws, sub, "src/tui.rs", "fn draw() { step() }\n", "feat: clean")
    scoped, full = Scan(ws, ws.base), Scan(ws, None)
    assert scoped.clean and full.clean and scoped.scanned == 1 and full.total > 1


def test_submodule_an_untracked_file_in_app_is_read(pinned):
    ws, _ = pinned
    (ws.path / "app/src/new.rs").write_text("// the marnox\n")
    assert ("internal", "src/new.rs:1") in kinds(Scan(ws, ws.base))


def test_submodule_a_base_pin_app_does_not_hold_scans_the_whole_tree(pinned):
    ws, _ = pinned
    ws.git("update-index", "--cacheinfo", f"160000,{'1' * 40},app")
    ws.git("commit", "-q", "-m", "chore: a pin never fetched")  # the index as set: `add -A` would restage app/
    gone = ws.git("rev-parse", "HEAD")
    assert ws.git("rev-parse", "HEAD:app") == "1" * 40
    ws.commit("chore: back")
    s = Scan(ws, gone)
    assert "whole tree" in s.how and "doesn't read" in s.how and s.clean


def test_submodule_the_swap_scans_the_whole_tree(repo, tmp_path):
    """The base holds app/ as a folder and HEAD a submodule: no one diff spans both, so every file is read."""
    sub = Repo(tmp_path / "app-repo")
    for rel, text in BASE_FILES.items():
        if rel.startswith("app/"):
            sub.write(rel[len("app/"):], text)
    sub.write("src/tui.rs", "fn draw() {} // ask the marnox\n")
    sub.commit("feat: the app, with a hit")
    repo.git("rm", "-r", "-q", "app")
    repo.git("-c", "protocol.file.allow=always", "submodule", "add", "-q", str(sub.path), "app")
    repo.commit("feat!: app/ becomes a submodule")
    s = Scan(repo, repo.base)
    assert "a folder at" in s.how and ("internal", "src/tui.rs:1") in kinds(s) and s.scanned == s.total


def test_submodule_not_checked_out_doesnt_pass(pinned, tmp_path):
    """A clone that never ran `git submodule update --init`: the scanner can't read app/, so it never passes."""
    ws, _ = pinned
    fresh = tmp_path / "fresh"
    subprocess.run(["git", "clone", "-q", str(ws.path), str(fresh)], check=True, capture_output=True)
    with pytest.raises(subprocess.CalledProcessError):
        Scan(type("R", (), {"path": fresh})(), ws.base)


def bare(tmp_path, name, seed, refs):
    """A bare repository at tmp_path/name holding `refs` ({ref: sha}) from seed's objects."""
    path = tmp_path / name
    subprocess.run(["git", "init", "-q", "--bare", "-b", "main", str(path)], check=True)
    seed.git("push", "-q", str(path), *[f"{sha}:{ref}" for ref, sha in refs.items()])
    return path


def split_remote(seed, tmp_path, fetch_main):
    """origin fetches from a repository whose main is `fetch_main` and pushes to one whose main is seed.second."""
    push_side = bare(tmp_path, "push.git", seed, {"refs/heads/main": seed.second, "refs/heads/feat": seed.second})
    fetch_side = bare(tmp_path, "fetch.git", seed, {"refs/heads/main": fetch_main, "refs/heads/feat": seed.second})
    seed.git("remote", "add", "origin", str(fetch_side))
    seed.git("remote", "set-url", "--push", "origin", str(push_side))
    return push_side


def test_prepush_remote_a_name_asks_its_push_url_so_a_fetch_side_forgery_fails(seed, rules_dir, tmp_path):
    forged = forged_merge(seed, GPGSIG, [seed.second, seed.first])
    split_remote(seed, tmp_path, forged)
    assert found(cli("prepush", seed.path, rules_dir, SEED, "--remote", "origin", stdin=push(forged, seed.second)),
                 "Z", "web merge committer date\t+0100")


def test_prepush_remote_twin_a_split_remote_with_one_honest_main_passes(seed, rules_dir, tmp_path):
    split_remote(seed, tmp_path, seed.second)
    tip = raw_commit(seed, SEED, [seed.second], False, "feat: more")
    assert cli("prepush", seed.path, rules_dir, SEED, "--remote", "origin", stdin=push(tip, seed.second))[0] == 0


def test_prepush_remote_the_clones_insteadof_never_answers_for_the_push_url(seed, rules_dir, tmp_path):
    forged = forged_merge(seed, GPGSIG, [seed.second, seed.first])
    push_side = bare(tmp_path, "push.git", seed, {"refs/heads/main": seed.second, "refs/heads/feat": seed.second})
    fetch_side = bare(tmp_path, "fetch.git", seed, {"refs/heads/main": forged})
    seed.git("config", f"url.{fetch_side}.insteadOf", str(push_side))
    assert found(cli("prepush", seed.path, rules_dir, SEED, "--remote", push_side, stdin=push(forged, seed.second)),
                 "Z", "web merge committer date\t+0100")


def test_prepush_remote_only_refs_heads_main_itself_is_main(seed, rules_dir, tmp_path):
    # ls-remote's pattern matches a ref's tail: refs/heads/a/refs/heads/main is listed before refs/heads/main
    forged = forged_merge(seed, GPGSIG, [seed.second, seed.first])
    remote = bare(tmp_path, "remote.git", seed, {"refs/heads/main": seed.second, "refs/heads/feat": seed.second,
                                                 "refs/heads/a/refs/heads/main": forged})
    assert found(cli("prepush", seed.path, rules_dir, SEED, "--remote", remote, stdin=push(forged, seed.second)),
                 "Z", "web merge committer date\t+0100")


def test_prepush_remote_twin_with_no_lookalike_branch_main_is_found(seed, rules_dir, tmp_path):
    remote = bare(tmp_path, "remote.git", seed, {"refs/heads/main": seed.second, "refs/heads/feat": seed.first})
    tip = raw_commit(seed, SEED, [seed.second], False, "feat: more")
    assert cli("prepush", seed.path, rules_dir, SEED, "--remote", remote, stdin=push(tip, seed.first))[0] == 0


def test_prepush_remote_a_global_insteadof_that_rewrites_the_push_url_is_refused(seed, rules_dir, tmp_path, monkeypatch):
    # a global url.<fetch>.insteadOf = <push> with an identity pushInsteadOf: git pushes to <push>, while ls-remote
    # <push> would be rewritten to <fetch>, whose main is a forgery
    forged = forged_merge(seed, GPGSIG, [seed.second, seed.first])
    push_side = bare(tmp_path, "push.git", seed, {"refs/heads/main": seed.second, "refs/heads/feat": seed.second})
    fetch_side = bare(tmp_path, "fetch.git", seed, {"refs/heads/main": forged})
    cfg = tmp_path / "gitconfig"
    cfg.write_text(f'[url "{fetch_side}"]\n\tinsteadOf = {push_side}\n[url "{push_side}"]\n\tpushInsteadOf = {push_side}\n')
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(cfg))
    assert found(cli("prepush", seed.path, rules_dir, SEED, "--remote", push_side, stdin=push(forged, seed.second)),
                 "R", "an insteadOf rewrites it")


def test_prepush_remote_twin_a_global_insteadof_for_another_url_passes(seed, rules_dir, tmp_path, monkeypatch):
    remote = bare(tmp_path, "remote.git", seed, {"refs/heads/main": seed.second, "refs/heads/feat": seed.first})
    cfg = tmp_path / "gitconfig"
    cfg.write_text('[url "https://example.com/mirror/"]\n\tinsteadOf = https://example.com/upstream/\n')
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(cfg))
    tip = raw_commit(seed, SEED, [seed.second], False, "feat: more")
    assert cli("prepush", seed.path, rules_dir, SEED, "--remote", remote, stdin=push(tip, seed.first))[0] == 0


def test_a_binary_pin_never_exempts_the_contents_from_scanning(rules_dir):
    path = "assets/tool.bin"
    data = b"\0 T7 M0 \xc2\xa7 S6\n\0"
    key = leakscan.blob_key(data)
    (rules_dir / "allow.tsv").write_text(f"binary\t{path}\t{key}\n")
    rules = leakscan.Rules(rules_dir)
    leakscan.scan_tree(rules, {path: key}, {path: data}.__getitem__)
    hits = {(kind, match) for kind, _, match in rules.hits}
    assert {("reqid", "T7"), ("milestone", "M0"), ("section", "§"), ("reqid", "S6")} <= hits
    assert all(kind != "binary" for kind, _ in hits)
