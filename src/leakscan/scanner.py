"""Git-history and tree scanning primitives for leakscan.

The command line lives in `leakscan.cli`. This module holds the git-object rules and the in-memory tree scan:

  R  (seed) the refs are exactly refs/heads/<branch>; `rev-list --all` = `rev-list <branch>`; tag objects scanned.
     (range) <old> is an ancestor of <new>: no rewrite.
  I  every author is <identity>. Every committer is <identity>, except GitHub's merge committer
     `GitHub <noreply@github.com>`, allowed ONLY on a commit with exactly two parents that carries `gpgsig`.
     No other header (encoding, mergetag, gpgsig-sha256, a gpgsig anywhere else). The gpgsig text is scanned.
     An author, committer or gpgsig header written twice is a finding on any commit.
  Z  every commit is dated +0000, a GitHub web merge included. `--accept-merge-zone` exempts a GitHub merge's
     zone only, and only when its gpgsig verifies offline against the pinned web-flow key (GITHUB_MERGER_KEY /
     keys/github-web-flow.gpg); every other commit stays +0000. A signature that doesn't verify, by another key,
     or with no gpg to check it is a finding, never a pass.
  M  every message.  P  every path of every commit's tree (a gitlink fails).
  B  every blob the push (seed) or the range (range) adds, once: as UTF-8, and when binary also as UTF-16 LE/BE;
     gzip, xz, bz2 and zip members are opened and scanned; base64 runs (24+ chars) and %-escapes are decoded and
     scanned. Every binary blob needs a `binary` allow row naming its path AND its blob sha.
  D  optional: a configured contract path prefix written in a blob names a path of the published tree.
  H  no blob, message or text holds a digest from private.json.
  The floor: a private.json entry under 4 characters is refused.
"""
import multiprocessing
import os
import shutil
import subprocess
import tempfile
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

from .decode import _may_use, _row_paths, _surely_unused, decoded, scan_blob, tree_paths
from .rules import GITLINK

GITHUB_MERGER = "GitHub <noreply@github.com>"
# GitHub's web-flow key, which signs the merges GitHub makes. GITHUB_KEY_FILE is https://github.com/web-flow.gpg
# byte for byte as GitHub served it on 2026-11-21 (sha256 6e8af687f60cf3f403151c8fb1b26e95e6f9e424ca60cc8f3787bd4466a3ef84).
# It also holds GitHub's old key 4AEE18F83AFDEB23 (expired 2024-01-16), which is never accepted: a signature counts
# only when gpg's VALIDSIG names this primary key. When GitHub rotates the key, a new merge's signature names
# another key and fails rule Z with that key's id; the new key is pinned only by a reviewed change to both lines.
GITHUB_MERGE_KEY = "968479A1AFF927E37D1A566BB5690EEEBB952194"
GITHUB_KEY_FILE = Path(__file__).resolve().parent / "keys/github-web-flow.gpg"

def git(repo, *a):
    return subprocess.run(["git", "-C", repo, *a], capture_output=True, check=True).stdout


def remote_main(repo, remote):
    """The sha of refs/heads/main where a push goes, as that remote reports it, or None when it has no main.

    A remote's name resolves to its push URL (pushurl and pushInsteadOf applied), the pre-push hook passes the
    URL git pushes to, and ls-remote runs outside <repo>, so no fetch url or insteadOf of the clone's own config can
    answer for another repository. Any other config's insteadOf (global, system) that would rewrite the URL makes it
    refuse, since the push then goes to one repository and ls-remote would ask another: `git ls-remote --get-url`
    names, with no network, the URL it would ask. ls-remote's pattern matches a ref's tail, so only refs/heads/main
    itself counts. Returns (sha or None, a refusal or None).
    """
    named = subprocess.run(["git", "-C", repo, "remote", "get-url", "--push", remote], capture_output=True, text=True,
                           check=False)
    url = named.stdout.strip() if named.returncode == 0 else remote
    if "://" not in url and ":" not in url.split("/", 1)[0] and not Path(url).is_absolute():
        url = str((Path(repo) / url).resolve())  # a relative local path, as git reads it from the clone
    outside = Path(repo).anchor or "/"
    asked = subprocess.run(["git", "ls-remote", "--get-url", url], capture_output=True, check=True, text=True,
                           cwd=outside).stdout.strip()
    if asked != url:
        return None, f"ls-remote would ask {asked}, not the push URL {url}: an insteadOf rewrites it"
    out = subprocess.run(["git", "ls-remote", url, "refs/heads/main"], capture_output=True, check=True, text=True,
                         cwd=outside).stdout
    shas = [line.split()[0] for line in out.splitlines() if line.split()[1:] == ["refs/heads/main"]]
    return (shas[0] if shas else None), None

def parse_commit(raw):
    head, _, msg = raw.partition("\n\n")
    headers = []
    for line in head.split("\n"):
        if line.startswith(" ") and headers:  # a continuation line (gpgsig, mergetag)
            headers[-1][1] += "\n" + line[1:]
        else:
            k, _, v = line.partition(" ")
            headers.append([k, v])
    return headers, msg


def split_signature(data):
    """(payload, signature) of commit bytes `data`, as git verify-commit splits them: the payload is the commit less
    its gpgsig header and that header's continuation lines; the signature is the header's text, None with none."""
    head, sep, msg = data.partition(b"\n\n")
    keep, sig, inside = [], [], False
    for line in head.split(b"\n"):
        if inside and line.startswith(b" "):
            sig.append(line[1:])
            continue
        inside = line.startswith(b"gpgsig ")
        if inside:
            sig.append(line[len(b"gpgsig "):])
        else:
            keep.append(line)
    return b"\n".join(keep) + sep + msg, (b"\n".join(sig) + b"\n" if sig else None)


def github_signed(data, *, key_file=None, key_id=None):
    """Why commit bytes `data` are NOT signed by the pinned key, or "" when they are. gpg checks the signature
    offline, in a throwaway home holding only `key_file`'s keys; it counts only when gpg reports one good
    signature (GOODSIG) whose primary key (VALIDSIG's last field) is `key_id`. No gpg, no key file or any other
    answer is a reason, never a pass; a signature by another key names that key."""
    key_file = GITHUB_KEY_FILE if key_file is None else Path(key_file)
    key_id = GITHUB_MERGE_KEY if key_id is None else key_id
    payload, sig = split_signature(data)
    gpg = shutil.which("gpg")
    if sig is None:
        return "no gpgsig"
    if gpg is None:
        return "no gpg on PATH to verify the signature"
    if not key_file.is_file():
        return f"the pinned key file {key_file.name} is missing"
    # /tmp keeps the GNUPGHOME socket path short on macOS; chmod 0700 keeps gpg quiet about permissions.
    tmp_root = "/tmp" if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK) else None
    with tempfile.TemporaryDirectory(prefix="leakscan-gpg-", dir=tmp_root) as home:
        os.chmod(home, 0o700)
        run = [gpg, "--homedir", home, "--batch", "--no-tty", "--no-autostart", "--no-auto-key-retrieve",
               "--no-permission-warning", "--status-fd", "1"]
        env = {"PATH": os.environ.get("PATH", ""), "GNUPGHOME": home, "LC_ALL": "C"}
        imp = subprocess.run([*run, "--import", str(key_file)], capture_output=True, env=env, check=False)
        if imp.returncode != 0:
            return "the pinned key file does not import"
        sig_file = Path(home) / "commit.sig"
        sig_file.write_bytes(sig)
        out = subprocess.run([*run, "--verify", str(sig_file), "-"], input=payload, capture_output=True, env=env,
                             check=False)
    status = [line.split()[1:] for line in out.stdout.decode("utf-8", "replace").splitlines()
              if line.startswith("[GNUPG:] ")]
    kinds = [s[0] for s in status if s]
    valid = [s for s in status if s and s[0] == "VALIDSIG"]
    if (out.returncode == 0 and kinds.count("NEWSIG") == 1 and kinds.count("GOODSIG") == 1 and len(valid) == 1
            and valid[0][-1].upper() == key_id.upper()):
        return ""
    other = [s[-1] for s in valid] + [s[-1] if len(s) > 7 else s[1] for s in status if s and s[0] == "ERRSIG"]
    if other:
        return (f"signed by key {other[0]}, not the pinned {key_id} (if the signing key rotated, "
                "pin the new one in a reviewed change)")
    bad = [k for k in kinds if k in ("BADSIG", "EXPSIG", "EXPKEYSIG", "REVKEYSIG", "NODATA", "BADARMOR")]
    return f"the signature does not verify ({', '.join(bad) or f'gpg exit {out.returncode}'})"


def check_commit(rules, c, data, ident, *, key_file=None, key_id=None):
    """Rules I and Z, and the message scan, on commit `c`'s bytes `data`."""
    headers, msg = parse_commit(data.decode("utf-8", "replace"))
    keys = [k for k, _ in headers]
    parents = keys.count("parent")
    for k in ("author", "committer", "gpgsig"):
        if keys.count(k) > 1:
            rules.hit("I", f"{c[:12]} header", f"{k} written {keys.count(k)} times")
    people = [(k, *(v.rsplit(" ", 2) + ["", ""])[:3]) for k, v in headers if k in ("author", "committer")]
    committers = [p[1] for p in people if p[0] == "committer"]
    committer = committers[0] if len(committers) == 1 else ""
    gh_merge = committer == GITHUB_MERGER and parents == 2 and keys.count("gpgsig") == 1
    authors = [p[1] for p in people if p[0] == "author"] or ["(none)"]
    for a in authors:
        if a != ident:
            rules.hit("I", f"{c[:12]} author", a)
    for cm in committers or ["(none)"]:
        if cm != ident and not gh_merge:
            rules.hit("I", f"{c[:12]} committer", cm + ("" if cm != GITHUB_MERGER else
                      f" on a commit with {parents} parent(s){'' if 'gpgsig' in keys else ' and no gpgsig'}"))
    for k, v in headers:
        if k in ("tree", "parent", "author", "committer"):
            continue
        if k == "gpgsig" and gh_merge:
            rules.scan(f"{c[:12]} gpgsig", [], v)
            continue
        rules.hit("I", f"{c[:12]} header", k)
    late = [(k, tz) for k, _, _, tz in people if tz != "+0000"]
    if late and gh_merge and rules.accept_merge_zone:
        why = github_signed(data, key_file=key_file, key_id=key_id)  # exempt only a merge the pinned key signed
        if why:
            rules.hit("Z", f"{c[:12]} web merge gpgsig", why)
        else:
            late = []
    for k, tz in late:
        rules.hit("Z", f"{c[:12]} {'web merge ' if gh_merge else ''}{k} date", tz)
    rules.scan(f"{c[:12]} message", [], msg)

def scan_objects(rules, repo, commits, ident, objects, *, key_file=None, key_id=None):
    paths = {}
    for c in commits:
        check_commit(rules, c, git(repo, "cat-file", "commit", c), ident, key_file=key_file, key_id=key_id)
        for e in git(repo, "ls-tree", "-r", "-t", "-z", c).split(b"\0"):
            if e:
                meta, raw = e.split(b"\t", 1)
                _, typ, sha = meta.decode("ascii").split()
                path = raw.decode("utf-8", "replace")
                paths.setdefault(path, set()).add((typ, sha))
    rules.tree = set(paths)
    blobs = {}
    for path, objs in paths.items():
        for typ, sha in objs:
            if typ == "commit":
                rules.hit("P", path, "a gitlink (submodule) in a public tree")
            elif typ == "blob" and sha in objects:
                blobs.setdefault(sha, set()).add(path)
    for p in sorted(paths):
        rules.scan(f"path {p}", [p], p, is_path=True)
    for sha, ps in sorted(blobs.items()):
        data = git(repo, "cat-file", "blob", sha)
        scan_blob(rules, sha, ps, data)


# ---- the tree scan: a tree as {path: blob key}, scanned whole or against a base

_SCAN_POOL: dict = {}


def _scan_cpus():
    """The CPUs available to this process (respecting affinity and cgroup v2 cpu.max), at most 8."""
    try:
        n = len(os.sched_getaffinity(0))
    except AttributeError:
        n = os.cpu_count() or 1
    try:
        with open("/proc/self/cgroup", encoding="utf-8") as f:
            parts = [p for p in next(line[3:].strip() for line in f if line.startswith("0::")).split("/") if p]
        for depth in range(len(parts), -1, -1):
            try:
                with open(os.path.join("/sys/fs/cgroup", *parts[:depth], "cpu.max"), encoding="utf-8") as f:
                    quota, period = f.read().split()
                if quota != "max":
                    n = min(n, -(-int(quota) // int(period)))
            except (OSError, ValueError):
                continue
    except (OSError, StopIteration):
        pass
    return max(1, min(n, 8))


def _scan_chunk(chunk):
    """Scan a shard of blob keys in a forked worker, returning (hits, used)."""
    rules = _SCAN_POOL["rules"]
    groups = _SCAN_POOL["groups"]
    read = _SCAN_POOL["read"]
    rules.hits.clear()
    rules.used.clear()
    for k in chunk:
        scan_blob(rules, k, groups[k], read(min(groups[k])))
    return rules.hits, rules.used


def scan_tree(rules, keys, read, base=None):
    """Rules P, B, D and H, and the allow rows, over a tree: `keys` is {path: blob key, or GITLINK}, `read(path)` a
    file's bytes. With `base` None, the whole tree. With `base` ({path: key}, the tree at the base), only what the
    tree changed since it, and the result is the whole tree's less the hits the base already had where nothing
    changed (so on a base with no hit and no stale row, the whole tree's result):
    - a path whose key differs from the base's (added, deleted, edited, or a mode change that changes it) is
      scanned; so is every path of a blob such a path joins or leaves, since its hits are placed at the blob's first
      path and excused only when every path is;
    - rule D runs on every other blob, since a deleted path makes a cite of it dangling, and a base can already
      hold such a cite: rule D's hits are always the whole tree's;
    - an allow row that applies to a scanned path and none of the scanned files uses is looked for in the other
      files it applies to; it is stale only when none uses it. A row that applies to no scanned path is used as it
      was at the base.
    Returns the number of files scanned."""
    rules.tree = tree_paths(keys)
    groups = {}
    for p, k in keys.items():
        groups.setdefault(k, set()).add(p)
    if base is None:
        changed = set(rules.tree)
        blobs = set(groups)
    else:
        changed = {p for p in keys.keys() & base.keys() if keys[p] != base[p]}  # an edit (or a new gitlink commit)
        # an added or a deleted file, and a folder that came or went with it (rule P reads a folder's path too)
        changed |= rules.tree ^ tree_paths(base)
        blobs = {keys[p] for p in changed if p in keys} | {base[p] for p in changed if base.get(p) in groups}
    blobs.discard(GITLINK)
    data, views = {}, {}

    def bytes_of(k):
        if k not in data:
            data[k] = read(min(groups[k]))
        return data[k]

    def views_of(k):  # each view's text and its lower case, for _may_use
        if k not in views:
            views[k] = [(t, t.lower()) for _, t in decoded(bytes_of(k))]
        return views[k]

    for p in sorted(changed & rules.tree):
        if keys.get(p) == GITLINK:
            rules.hit("P", p, "a gitlink (submodule) in a public tree")
        rules.scan(f"path {p}", [p], p, is_path=True)
    sorted_blobs = sorted(blobs)
    can_fork = (
        len(sorted_blobs) >= 64
        and "fork" in multiprocessing.get_all_start_methods()
        and not multiprocessing.current_process().daemon
    )
    workers = _scan_cpus() if can_fork else 1
    if workers > 1:
        _SCAN_POOL.clear()
        _SCAN_POOL.update({"rules": rules, "groups": groups, "read": read})
        # Contiguous shards keep hits in exact sorted_blobs order when concatenated.
        step = (len(sorted_blobs) + workers - 1) // workers
        chunks = [sorted_blobs[i:i + step] for i in range(0, len(sorted_blobs), step)]
        try:
            ctx = multiprocessing.get_context("fork")
            with ProcessPoolExecutor(max_workers=len(chunks), mp_context=ctx) as pool:
                for hits, used in pool.map(_scan_chunk, chunks):
                    rules.hits.extend(hits)
                    rules.used.update(used)
        finally:
            _SCAN_POOL.clear()
    else:
        for k in sorted_blobs:
            scan_blob(rules, k, groups[k], bytes_of(k))
    scanned = sum(len(groups[k]) for k in blobs)
    if base is None:
        return scanned
    rest = sorted(set(groups) - blobs - {GITLINK})
    # rule D reads the tree's paths, so it reads every file, even when no path changed: a base can already hold a
    # dangling cite (two pull requests, each green, one deleting a file and one citing it), and the next push must
    # find it again
    for k in rest:
        scan_blob(rules, k, groups[k], bytes_of(k), only={"D"})
    touched = changed | {p for k in blobs for p in groups[k]}
    for i, row in enumerate(rules.allow):
        if i in rules.used:
            continue
        if not _row_paths(row, touched):  # no scanned path: its use is the base's
            rules.used.add(i)
            continue
        here = rules.hits[:]  # a file looked at only for this row's use: its hits are the base's, not reported
        for p in sorted(_row_paths(row, rules.tree - changed)):
            if i in rules.used:
                break
            if _may_use(rules, row, None, b"", [(p, p.lower())]):
                rules.scan(f"path {p}", [p], p, is_path=True)
        if not row[0].endswith("@path"):
            for k in sorted({keys[p] for p in _row_paths(row, keys.keys()) if keys[p] in rest}):
                if i in rules.used:
                    break
                if not _surely_unused(row, bytes_of(k)) and _may_use(rules, row, k, bytes_of(k), views_of(k)):
                    scan_blob(rules, k, groups[k], bytes_of(k))
        rules.hits[:] = here
    return scanned



