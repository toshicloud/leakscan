"""Shared fixtures, stand-in data, and repository helpers for test_leakscan*.py.

Every token here is a made-up stand-in: the list below holds the sha256 of `plinker` (an internal role),
`marnox` (an internal word), `the zorvane` (a domain phrase, as a name) and `brindlecove` (a private
repository, as a name).
"""

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SRC = Path(__file__).resolve().parents[1] / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

import leakscan  # noqa: E402

PATTERNS = """# kind<TAB>regex: public SHAPES only, compiled case-insensitive.
section	§|\\u00a7|\\bchapter \\d
milestone	(?-i:\\bM\\d{1,2}a?\\b)
reqid	(?-i:\\b[A-Z]{1,3}\\d{1,3}~\\d+(?:#[\\w-]+)?|(?<![\\w/.-])[RTSGQ]\\d{1,3}(?:#[\\w-]+)?\\b(?!~))
privpath	/home/\\w+|(?<![\\d.])100\\.(?:6[4-9]|[7-9]\\d|1[01]\\d|12[0-7])(?:\\.\\d{1,3}){2}(?![\\d.])
privpath	(?<![\\w.-])\\.notes/
privpath@msg	/tmp/|(?<![\\w.])~/|\\$HOME\\b|\\$\\{HOME\\}
email	[\\w.%+-]+@[\\w-]+(?:\\.[\\w-]+)*\\.[a-z]{2,}\\b
product	\\bopen[ _-]?code\\b
internal@msg	(?-i:(?:^|\\s)[a-z]{1,2}/[a-z0-9][\\w.]*-[\\w.-]*)
"""

TREE = "app"
RULES_DIR = "rules/"
CONTRACT_PREFIXES = "contracts/data,contracts/schemas,contracts/proto,contracts/wire"
# A change to any of these changes what the scan finds, so the scan reads the whole tree.
SCANNER_SOURCES = (
    "rules/",
    "src/leakscan/scanner.py",
    "src/leakscan/rules.py",
    "src/leakscan/decode.py",
    "src/leakscan/cli.py",
)

SEED = "seed <1+seed@users.noreply.github.com>"

STANDINS = [
    {"family": "internal", "kind": "word", "label": "an internal role", "length": 7,
     "sha256": "be3297cd7e9e3debcc81c954ca50851191f5cd13ff83fbee0dcc974c9bca748d"},
    {"family": "internal", "kind": "word", "label": "an internal word", "length": 6,
     "sha256": "2eb19deb2cd7f76cceaf0986935ac9310084b7d39fbafd87fcaa141c66ea007b"},
    {"family": "internal", "kind": "name", "label": "a domain phrase, path-scoped", "length": 10,
     "sha256": "74738f64e1735a19753b22445810955b41cbc7094c8c0a6d11b4a8e1cc83a0b2"},
    {"family": "internal", "kind": "name", "label": "a private repository", "length": 11,
     "sha256": "8e519bc3ae44bf9535bb04193f4ffd4cddf8c44a277e11f31432b04e7508bdd7"},
]


GPGSIG = "gpgsig -----BEGIN PGP SIGNATURE-----\n \n wsFcBAABCAAQBQJstandinstandinstandin\n -----END PGP SIGNATURE-----\n"


def sha(text):
    return hashlib.sha256(text.encode()).hexdigest()


BASE_FILES = {
    "app/contracts/a.proto": 'syntax = "proto3";\n// only the zorvane writes its key\n',
    "app/contracts/data/list.json": '{"x": 1}\n',
    "app/src/cite.rs": "// the list is contracts/data/list.json\n",
    "app/src/prompt-base.md": "# from OpenCode's system text\nYou run in a coding brindle cove.\n- on tools.opencode.session_move\n",
    "app/src/gate_table.rs": 'let rows = [\n    ("100.64.0.1", false),\n];\n',
    "app/src/contact.txt": "example: foo@example.com\n",
    "app/src/tui.rs": "fn draw() {}\n",
    "app/kernel/k.rs": "// a plinker runs the loop\n",
    "app/kernel/k2.rs": "fn step() {}\n",
    "app/NOTICES/third-party.txt": "portions from OpenCode (MIT)\n",
    "app/guides/marnox-guide.md": "# the guide\n",
    "app/guides/other.md": "# other\n",
    "workspace/notes.md": "not published\n",
    ".gitignore": "app/target/\n",
}


ALLOW = (
    "# kind<TAB>path<TAB>match\n"
    "internal\tcontracts/*\tthe zorvane\n"
    "product\tsrc/prompt-base.md\tOpenCode\n"
    "internal\tsrc/prompt-base.md:2\tbrindle cove\n"
    "product\tsrc/prompt-base.md:3\topencode\n"
    "privpath\tsrc/gate_table.rs:2\t100.64.0.1\n"
    "email\tsrc/contact.txt\tfoo@example.com\n"
    f"internal\tkernel/*\tsha256:{sha('plinker')}\n"
    "product\tNOTICES/*\tOpenCode\n"
    "internal\tguides/*\tmarnox\n"
)


class Repo:
    def __init__(self, path):
        self.path = path
        path.mkdir(parents=True)
        self.git("init", "-q", "-b", "main")

    def git(self, *args, check=True):
        env = {**os.environ, "GIT_AUTHOR_DATE": "1795100000 +0000", "GIT_COMMITTER_DATE": "1795100000 +0000",
               "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull}
        out = subprocess.run(["git", "-C", str(self.path), "-c", "user.name=seed", "-c",
                              "user.email=1+seed@users.noreply.github.com", *args],
                             capture_output=True, env=env, check=check)
        return out.stdout.decode().strip()

    def write(self, rel, data):
        p = self.path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(data if isinstance(data, bytes) else data.encode())

    def commit(self, msg="change"):
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", msg)
        return self.git("rev-parse", "HEAD")


def make_repo(tmp_path, monkeypatch):
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    r = Repo(tmp_path / "w")
    for rel, text in BASE_FILES.items():
        r.write(rel, text)
    r.write("rules/patterns.tsv", PATTERNS)
    r.write("rules/private.json", json.dumps(STANDINS))
    r.write("rules/allow.tsv", ALLOW)
    r.base = r.commit("build: the workspace")
    return r


# ---- scoped tree scanning helper (the public scanner's scan_tree over a git worktree) ----

def push_to_main(environ=None):
    environ = os.environ if environ is None else environ
    return (environ.get("GITHUB_ACTIONS") == "true" and environ.get("GITHUB_EVENT_NAME") == "push"
            and environ.get("GITHUB_REF") == "refs/heads/main")


def _git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True).stdout


def base_rev(environ=None):
    environ = os.environ if environ is None else environ
    against = environ.get("BREAKING_AGAINST")
    if not against:
        return "main"
    m = re.search(r"#(?:.*,)?(?:ref|tag|branch)=([^,]+)", against)
    return m.group(1) if m else None


def _submodule(repo):
    entry = _git(repo, "ls-files", "-z", "-s", "--", TREE).decode("utf-8", "surrogateescape").split("\0")[0]
    if not (entry.startswith("160000 ") and entry.endswith("\t" + TREE)):
        return False
    if not (Path(repo) / TREE / ".git").exists():
        raise subprocess.CalledProcessError(1, ["git", "-C", TREE], b"",
                                            f"{TREE}/ is a submodule that isn't checked out".encode())
    return True


def _tree_now(repo):
    root = Path(repo) / TREE
    sub = _submodule(repo)
    where, spec = (root, ()) if sub else (repo, ("--", TREE))
    listed = _git(where, "ls-files", "-z", "-s", *spec).decode("utf-8", "surrogateescape").split("\0")
    modes = {}
    for e in listed:
        if e:
            meta, path = e.split("\t", 1)
            modes[path] = meta.split()[0]
    others = _git(where, "ls-files", "-z", "--others", "--exclude-standard", *spec)
    for path in others.decode("utf-8", "surrogateescape").split("\0"):
        if path:
            modes.setdefault(path, "100644")
    if sub:
        modes = {f"{TREE}/{p}": m for p, m in modes.items()}
    keys, files = {}, {}
    for path, mode in modes.items():
        rel = path[len(TREE) + 1:]
        if mode == "160000":
            keys[rel] = leakscan.GITLINK
            continue
        p = Path(repo) / path
        if p.is_symlink():
            files[rel] = os.readlink(p).encode("utf-8", "surrogateescape")
        elif p.is_file():
            files[rel] = None
        else:
            continue
        keys[rel] = None

    def read(rel):
        if files[rel] is None:
            files[rel] = (root / rel).read_bytes()
        return files[rel]

    return keys, read


def _gitlink_at(repo, rev):
    entry = _git(repo, "ls-tree", "-z", rev, "--", TREE).decode("utf-8", "surrogateescape").split("\0")[0]
    return entry.split()[2] if entry.startswith("160000 commit ") else None


def _tree_at(repo, rev):
    link = _gitlink_at(repo, rev)
    where, args = (Path(repo) / TREE, (link,)) if link else (repo, (rev, "--", f"{TREE}/"))
    out = {}
    for e in _git(where, "ls-tree", "-r", "-z", *args).decode("utf-8", "surrogateescape").split("\0"):
        if e:
            meta, path = e.split("\t", 1)
            _, typ, sha_ = meta.split()
            out[path if link else path[len(TREE) + 1:]] = leakscan.GITLINK if typ == "commit" else sha_
    return out


def scan_scope(repo, rules, base):
    """Scan the configured tree in `repo`'s working tree against revision `base`."""
    keys, read = _tree_now(repo)
    base_keys, why = None, None
    if base is None:
        why = "no base named"
    else:
        try:
            commit = _git(repo, "rev-parse", "--verify", "-q", f"{base}^{{commit}}").decode().strip()
            if os.environ.get("GITHUB_ACTIONS") == "true" and commit == _git(repo, "rev-parse", "HEAD").decode().strip():
                why = f"base {base} is HEAD itself in CI"
            elif push_to_main():
                why = "a push to main"
            else:
                changed = _git(repo, "diff", "--no-renames", "--name-only", "-z", commit, "--").decode(
                    "utf-8", "surrogateescape").split("\0")
                changed += _git(repo, "ls-files", "-z", "--others", "--exclude-standard", "--").decode(
                    "utf-8", "surrogateescape").split("\0")
                rule_change = sorted({p for p in changed if p.startswith(SCANNER_SOURCES)})
                if rule_change:
                    why = f"the rules or the scanner changed since {base} ({', '.join(rule_change)})"
                elif _submodule(repo) and not _gitlink_at(repo, commit):
                    why = f"{TREE}/ is a folder at {base} and a submodule now"
                elif not _submodule(repo) and _gitlink_at(repo, commit):
                    why = f"{TREE}/ was a submodule at {base} and is a folder now"
                else:
                    base_keys = _tree_at(repo, commit)
                    now = {p[len(TREE) + 1:] for p in changed if p.startswith(f"{TREE}/")}
                    if _submodule(repo):
                        link = _gitlink_at(repo, commit)
                        now = {p for p in _git(Path(repo) / TREE, "diff", "--no-renames", "--name-only", "-z",
                                               link, "--").decode("utf-8", "surrogateescape").split("\0") if p}
                    for rel in keys:
                        if rel in now or rel not in base_keys:
                            if keys[rel] is None:
                                keys[rel] = leakscan.blob_key(read(rel))
                        elif keys[rel] is None:
                            keys[rel] = base_keys[rel]
        except subprocess.CalledProcessError:
            why = f"base {base} doesn't read"
    if base_keys is None:
        for rel in keys:
            if keys[rel] is None:
                keys[rel] = leakscan.blob_key(read(rel))
    scanned = leakscan.scan_tree(rules, keys, read, base_keys)
    files = sum(k != leakscan.GITLINK for k in keys.values())
    how = (f"the whole tree ({why})" if base_keys is None
           else f"the paths changed against {base} ({scanned} files)")
    return scanned, files, how


DIGEST_BYTES = re.compile(leakscan.DIGEST.pattern.encode())


def digests_outside(rules, files):
    """Findings for every digest of the private list in `files` outside rules/ and the tree."""
    out = []
    for p in sorted(files):
        if p.startswith((RULES_DIR, f"{TREE}/")):
            continue
        data = files[p]
        for m in DIGEST_BYTES.finditer(data):
            if m.group(0).decode().lower() in rules.digests:
                line = data.count(b"\n", 0, m.start()) + 1
                out.append(f"{p}:{line}: H: a digest of the private list outside {RULES_DIR}")
    return out


def scan_workspace(repo, base):
    """{path: bytes} of files outside the tree and rules/ to look in for a digest."""
    every = _git(repo, "ls-files", "-z", "--cached", "--others", "--exclude-standard", "--").decode(
        "utf-8", "surrogateescape").split("\0")
    paths = None
    if base is not None:
        try:
            commit = _git(repo, "rev-parse", "--verify", "-q", f"{base}^{{commit}}").decode().strip()
            if not push_to_main() and not (os.environ.get("GITHUB_ACTIONS") == "true"
                                           and commit == _git(repo, "rev-parse", "HEAD").decode().strip()):
                changed = _git(repo, "diff", "--no-renames", "--name-only", "-z", commit, "--").decode(
                    "utf-8", "surrogateescape").split("\0")
                changed += _git(repo, "ls-files", "-z", "--others", "--exclude-standard", "--").decode(
                    "utf-8", "surrogateescape").split("\0")
                if f"{RULES_DIR}private.json" not in changed:
                    paths = changed
        except subprocess.CalledProcessError:
            pass
    out = {}
    for p in sorted(set(every if paths is None else paths)):
        f = Path(repo) / p
        if p and not p.startswith((RULES_DIR, f"{TREE}/")) and f.is_file() and not f.is_symlink():
            out[p] = f.read_bytes()
    return out


class Scan:
    def __init__(self, repo, base):
        rules = leakscan.Rules(repo.path / RULES_DIR, contract_prefixes=CONTRACT_PREFIXES)
        self.scanned, self.total, self.how = scan_scope(repo.path, rules, base)
        self.hits = set(rules.hits)
        self.stale = {rules.allow[i] for i in range(len(rules.allow)) if i not in rules.used}

    @property
    def clean(self):
        return not self.hits and not self.stale


def proves_scope(repo, commits):
    """The scope proof over a history (first parents, oldest first; the first is clean). Returns the whole-tree scan
    at the last commit and the scoped scan of the whole push."""
    full = []
    for c in commits:
        repo.git("checkout", "-q", c)
        full.append(Scan(repo, None))
    assert full[0].clean, (full[0].hits, full[0].stale)
    for i in range(1, len(commits)):
        repo.git("checkout", "-q", commits[i])
        s, f, before = Scan(repo, commits[i - 1]), full[i], full[i - 1]
        at = f"step {i}"
        assert s.hits <= f.hits, (at, s.hits - f.hits)
        assert f.hits - s.hits <= before.hits, (at, f.hits - s.hits)
        assert s.stale <= f.stale, (at, s.stale - f.stale)
        assert f.stale - s.stale <= before.stale, (at, f.stale - s.stale)
        if before.clean:
            assert (s.hits, s.stale) == (f.hits, f.stale), at
    push = Scan(repo, commits[0])
    assert (push.hits, push.stale) == (full[-1].hits, full[-1].stale)
    return full[-1], push


def kinds(scan):
    return sorted((k, w) for k, w, _ in scan.hits)


def make_rules_dir(tmp_path):
    d = tmp_path / "rules"
    d.mkdir()
    (d / "patterns.tsv").write_text(PATTERNS)
    (d / "private.json").write_text(json.dumps(STANDINS))
    (d / "allow.tsv").write_text("")
    return d


def cli(*args, stdin="", env=None):
    run_env = {**os.environ, "PYTHONPATH": str(SRC), "LEAK_IDENT": SEED}
    if env:
        run_env.update(env)
    out = subprocess.run([sys.executable, "-m", "leakscan", *map(str, args)], input=stdin, capture_output=True,
                         text=True, env=run_env)
    return out.returncode, [line.split("\t") for line in out.stdout.splitlines()], out.stderr


def make_seed(tmp_path):
    r = Repo(tmp_path / "seed")
    r.write("src/tui.rs", "fn draw() {}\n")
    r.first = r.commit("build: the workspace")
    r.write("src/tui.rs", "fn draw() { redraw() }\n")
    r.second = r.commit("feat: redraw")
    return r


def raw_commit(repo, committer, parents, sig, msg, zone="+0000", author=SEED, author_zone=None):
    tree = repo.git("rev-parse", "HEAD^{tree}")
    text = f"tree {tree}\n" + "".join(f"parent {p}\n" for p in parents)
    text += f"author {author} 1795108446 {author_zone or zone}\ncommitter {committer} 1795108446 {zone}\n"
    text += (GPGSIG if sig else "") + "\n" + msg + "\n"
    out = subprocess.run(["git", "-C", str(repo.path), "hash-object", "-t", "commit", "-w", "--stdin"],
                         input=text.encode(), capture_output=True, check=True)
    sha_ = out.stdout.decode().strip()
    repo.git("update-ref", "refs/heads/main", sha_)
    return sha_


def web_merge(seed, **kw):
    seed.git("branch", "-q", "side", seed.first)
    m = raw_commit(seed, "GitHub <noreply@github.com>", [seed.second, seed.first], kw.pop("sig", True),
                   kw.pop("msg", "Merge pull request #3 from acme/feat-tui-scroll"), **kw)
    seed.git("branch", "-q", "-D", "side")
    return m


def found(result, kind, text):
    code, lines, _ = result
    return code == 1 and any(row[0] == kind and text in "\t".join(row[1:]) for row in lines)


GH_MERGER = "GitHub <noreply@github.com>"


FORGED = {
    "junk_pgp": "gpgsig -----BEGIN PGP SIGNATURE-----\n \n not a signature at all\n -----END PGP SIGNATURE-----\n",
    "not_pgp": "gpgsig x\n",
    "ssh": "gpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lHAAAAAQ\n -----END SSH SIGNATURE-----\n",
    "copied": GPGSIG,
}


def remote_with(seed, tmp_path, main, branch):
    """A bare remote whose main is `main` and whose branch feat is `branch`."""
    remote = tmp_path / "remote.git"
    subprocess.run(["git", "init", "-q", "--bare", str(remote)], check=True)
    seed.git("push", "-q", str(remote), f"{main}:refs/heads/main", f"{branch}:refs/heads/feat")
    return remote


def forged_merge(seed, sig, parents):
    tree = seed.git("rev-parse", "HEAD^{tree}")
    text = f"tree {tree}\n" + "".join(f"parent {p}\n" for p in parents)
    text += f"author {SEED} 1795108446 +0100\ncommitter {GH_MERGER} 1795108446 +0100\n"
    text += sig + "\nMerge pull request #3 from acme/x\n"
    out = subprocess.run(["git", "-C", str(seed.path), "hash-object", "-t", "commit", "-w", "--stdin"],
                         input=text.encode(), capture_output=True, check=True)
    return out.stdout.decode().strip()


def taking_main(seed, tmp_path):
    """A branch that takes main: main holds two GitHub web merges at +0100, and the branch adds one merge commit
    of its own at +0000 on top of its old head and that main."""
    m1 = raw_commit(seed, GH_MERGER, [seed.second, seed.first], True, "Merge pull request #1 from acme/a",
                    zone="+0100")
    m2 = raw_commit(seed, GH_MERGER, [m1, seed.first], True, "Merge pull request #2 from acme/b", zone="+0100")
    remote = remote_with(seed, tmp_path, m2, seed.second)
    own = raw_commit(seed, SEED, [seed.second, m2], False, "Merge main into feat")
    return remote, own


def push(tip, old):
    return f"refs/heads/feat {tip} refs/heads/feat {old}\n"
