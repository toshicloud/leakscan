"""Command line interface for leakscan."""

import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

from .rules import Rules
from .scanner import check_commit, git, remote_main, scan_objects

USAGE = """Scan a public repository's history and tree for leaks.

usage:
  leakscan seed    <repo> <rules-dir> <identity> [branch=main]
  leakscan range   <repo> <rules-dir> <identity> <old> <new>
  leakscan prepush <repo> <rules-dir> <identity> [--branches <remote-main-sha> | --remote <remote>]
  leakscan text    <rules-dir> <label>
  leakscan identity <repo> <rules-dir> <identity> <commit>...

  prepush reads git's pre-push lines on stdin (<local ref> <local sha> <remote ref> <remote sha>).
  --remote asks the remote for its main (git ls-remote <remote> refs/heads/main), never a local ref;
  that commit must be in <repo>. A branch already on the remote is scanned from its old head, less what
  that main holds. --branches names the remote main sha directly for a working clone.
  text reads the text on stdin (a branch name, PR title/body, merge message).
  identity runs rules I and Z alone on the named commits.
  An identity of `-` is read from LEAK_IDENT, so a personal address never reaches argv or a log.

options:
  --show                      print each match (never in CI: a private token could reach the log)
  --accept-merge-zone         let a verified GitHub web merge carry a non-UTC zone (rule Z)
  --contract-prefixes <csv>   enable rule D for these path prefixes (off by default)
  --gpg-key <path>            pinned OpenPGP key file for --accept-merge-zone
  --merge-key-id <hex>        pinned primary key fingerprint for --accept-merge-zone
  --allowlist <path>          allow rows file (default: <rules-dir>/allow.tsv)
  -h, --help                  show this help

The rules dir holds patterns.tsv (public SHAPES only: `kind<TAB>regex`, compiled case-insensitive),
private.json (the private tokens as hashes: sha256 of the lowercased token, its length, a label saying
whose it is and never what it is), and allow.tsv (`kind<TAB>path glob<TAB>exact match`; kind `binary`
pins a blob sha). An allow row no hit uses is reported stale.
Allow rows: a row's match is compared case-insensitively, except a `product` row's, which is byte-fixed
(`OpenCode` excuses `OpenCode`, never `opencode`). A `<kind>@path` row excuses only a hit on a file's
path (rule P), never a hit in its blob. An EXACT row names `<path>:<line>` (no glob) and excuses only a
hit on that line of that file's plain text whose match is byte-equal to the row's. A row whose match is
`sha256:<64 hex>` holds a listed token's digest instead of the token, so allow.tsv names no private token:
it excuses only a hit from private.json whose matched text hashes to it (lowercased first, except on an
exact row).

Rules:
  R  (seed) the refs are exactly refs/heads/<branch>; rev-list --all = rev-list <branch>; tag objects scanned.
     (range) <old> is an ancestor of <new>: no rewrite.
  I  every author is <identity>. Every committer is <identity>, except GitHub's merge committer
     `GitHub <noreply@github.com>`, allowed ONLY on a commit with exactly two parents that carries `gpgsig`.
     No other header. The gpgsig text is scanned. A duplicate author, committer or gpgsig header is a finding.
  Z  every commit is dated +0000, a GitHub web merge included. --accept-merge-zone exempts a GitHub merge's
     zone only, and only when its gpgsig verifies offline against the pinned key; every other commit stays
     +0000. A signature that doesn't verify, by another key, or with no gpg to check it is a finding.
  M  every message.  P  every path of every commit's tree (a gitlink fails).
  B  every blob added: as UTF-8, and when binary also as UTF-16 LE/BE; gzip, xz, bz2 and zip members are
     opened and scanned; base64 runs (24+ chars) and %-escapes are decoded and scanned. Every binary blob
     needs a `binary` allow row naming its path AND its blob sha. Even pinned binaries are read whole.
  D  optional (--contract-prefixes): a configured prefix path written in a blob names a path of the tree.
  H  no blob, message or text holds a digest from private.json.
  The floor: a private.json entry under 4 characters is refused.
Exit 0 only when nothing is found; 1 on hits or stale allow rows; 2 on invalid usage."""

_VALUE_OPTS = {
    "--contract-prefixes": "contract_prefixes",
    "--gpg-key": "gpg_key",
    "--merge-key-id": "merge_key_id",
    "--allowlist": "allowlist",
    "--branches": "branches",
    "--remote": "remote",
}
_FLAG_OPTS = {
    "--show": "show",
    "--accept-merge-zone": "accept_merge_zone",
}


class CLIError(Exception):
    pass


_KEY_ID = re.compile(r"(?:[0-9A-Fa-f]{16}|[0-9A-Fa-f]{32}|[0-9A-Fa-f]{40}|[0-9A-Fa-f]{64})")


def _validate_options(opts):
    if "gpg_key" in opts and not opts["gpg_key"].strip():
        raise CLIError("--gpg-key must not be empty")
    if "merge_key_id" in opts:
        key_id = opts["merge_key_id"].strip()
        if not _KEY_ID.fullmatch(key_id):
            raise CLIError("--merge-key-id must be a hex fingerprint (16, 32, 40 or 64 hex chars)")
        opts["merge_key_id"] = key_id


def parse_args(argv):
    opts = {"show": False, "accept_merge_zone": False}
    positional = []
    i = 0
    while i < len(argv):
        arg = argv[i]
        if arg in ("-h", "--help"):
            opts["help"] = True
            i += 1
            continue
        if arg in _FLAG_OPTS:
            opts[_FLAG_OPTS[arg]] = True
            i += 1
            continue
        name, eq, value = arg.partition("=")
        if name in _VALUE_OPTS:
            if not eq:
                i += 1
                if i >= len(argv):
                    raise CLIError(f"{name} needs a value")
                value = argv[i]
            opts[_VALUE_OPTS[name]] = value
            i += 1
            continue
        if arg.startswith("--") and arg != "--":
            raise CLIError(f"unknown option: {arg}")
        positional.append(arg)
        i += 1
    _validate_options(opts)
    return positional, opts


def finish(rules):
    for kind, where, s in rules.hits:
        print(f"{kind}\t{where}\t{s if rules.show else s.split(' = ', 1)[0]}")
    for i, row in enumerate(rules.allow):
        if i not in rules.used:
            print("stale-allow\t" + "\t".join(row))
    stale = len(rules.allow) - len(rules.used)
    print(f"# hits {len(rules.hits)} by kind {dict(sorted(Counter(h[0] for h in rules.hits).items()))} "
          f"stale allow rows {stale}", file=sys.stderr)
    return 1 if rules.hits or stale else 0


def _rules(rules_dir, opts):
    allow = None
    if opts.get("allowlist"):
        allow = Path(opts["allowlist"]).read_text(encoding="utf-8")
    return Rules(rules_dir, allow=allow, contract_prefixes=opts.get("contract_prefixes"))


def _gpg_options(opts):
    key_file = Path(opts["gpg_key"]) if "gpg_key" in opts else None
    return key_file, opts.get("merge_key_id")


def main(argv=None):
    argv = sys.argv[1:] if argv is None else list(argv)
    try:
        positional, opts = parse_args(argv)
    except CLIError as e:
        print(f"leakscan: {e}\n", file=sys.stderr)
        print(USAGE, file=sys.stderr)
        return 2
    if opts.get("help"):
        print(USAGE)
        return 0
    mode = positional[0] if positional else ""
    if mode not in ("text", "identity", "seed", "range", "prepush"):
        print(USAGE, file=sys.stderr)
        return 2
    if mode == "text":
        if len(positional) != 3:
            print("leakscan: text needs <rules-dir> <label>", file=sys.stderr)
            return 2
        rules = _rules(positional[1], opts)
        rules.show = opts["show"]
        rules.scan(f"text {positional[2]}", [], sys.stdin.read())
        rules.used = set(range(len(rules.allow)))  # a text uses no allow row: no stale report
        return finish(rules)
    if len(positional) < 4:
        print(f"leakscan: {mode} needs <repo> <rules-dir> <identity>", file=sys.stderr)
        return 2
    repo, rules_dir, ident = positional[1:4]
    if ident == "-":  # the identity from the environment, so a personal address never reaches argv or a log
        ident = os.environ.get("LEAK_IDENT")
        if ident is None:
            print("leakscan: LEAK_IDENT is not set", file=sys.stderr)
            return 2
    rules = _rules(rules_dir, opts)
    rules.show, rules.accept_merge_zone = opts["show"], opts["accept_merge_zone"]
    key_file, key_id = _gpg_options(opts)
    if mode == "identity":  # rules I and Z alone, on the named commits
        for c in positional[4:]:
            check_commit(rules, c, git(repo, "cat-file", "commit", c), ident,
                         key_file=key_file, key_id=key_id)
        rules.hits = [h for h in rules.hits if h[0] in ("I", "Z")]
        rules.used = set(range(len(rules.allow)))
        return finish(rules)
    if mode == "seed":
        if len(positional) > 5:
            print("leakscan: seed takes at most one branch name", file=sys.stderr)
            return 2
        branch = positional[4] if len(positional) > 4 else "main"
        refs = git(repo, "for-each-ref", "--format=%(refname)").decode().split()
        if refs != [f"refs/heads/{branch}"]:
            rules.hit("R", "refs", " ".join(refs) or "(none)")
        for r in refs:
            if git(repo, "cat-file", "-t", r).strip() == b"tag":
                rules.scan(f"{r} (tag object)", [], git(repo, "cat-file", "tag", r).decode("utf-8", "replace"))
        every = set(git(repo, "rev-list", "--all").decode().split())
        commits = git(repo, "rev-list", branch).decode().split()
        if every != set(commits):
            rules.hit("R", "rev-list", f"{len(every - set(commits))} commits outside {branch}")
        objects = {line.split()[0] for line in git(repo, "rev-list", "--objects", branch).decode().splitlines()}
    else:
        # prepush: git's pre-push lines on stdin (<local ref> <local sha> <remote ref> <remote sha>); every
        # pushed ref but refs/heads/main fails (a tag, another branch, a delete), and main is scanned as a range.
        if mode == "range":
            if len(positional) != 6:
                print("leakscan: range needs <repo> <rules-dir> <identity> <old> <new>", file=sys.stderr)
                return 2
            pairs = [(positional[4], positional[5], None)]
        elif len(positional) > 4:
            print("leakscan: prepush takes no extra positional arguments", file=sys.stderr)
            return 2
        else:
            pairs = []
        if mode == "prepush":
            # the seed clone: only main. A working clone (--branches <remote main sha>): any refs/heads/<name>
            # too, the name scanned as text and its commits as the range from the remote main.
            base = opts.get("branches")
            if opts.get("remote"):  # the main the remote reports: a local ref may be stale or moved
                base, refusal = remote_main(repo, opts["remote"])
                if refusal:
                    rules.hit("R", "remote main", refusal)
                if base and subprocess.run(["git", "-C", repo, "cat-file", "-e", f"{base}^{{commit}}"],
                                           capture_output=True, check=False).returncode != 0:
                    rules.hit("R", f"remote main {base[:12]}",
                              "the remote's main isn't in this clone: fetch it, then push")
                    base = None
            for line in sys.stdin.read().splitlines():
                lref, lsha, rref, rsha = line.split()
                branch = base and rref.startswith("refs/heads/") and rref != "refs/heads/main"
                if set(lsha) == {"0"} or not (rref == "refs/heads/main" or branch):
                    rules.hit("R", f"push {lref} -> {rref}",
                              "only main (and, in a working clone, a branch) may be pushed, never a tag or a delete")
                    continue
                if branch:
                    rules.scan(f"branch name {rref}", [], rref.removeprefix("refs/heads/"))
                old = base if branch and set(rsha) == {"0"} else (None if set(rsha) == {"0"} else rsha)
                # a branch already on the remote: less what the remote's main holds, already published and scanned
                pairs.append((old, lsha, base if branch and set(rsha) != {"0"} else None))
        commits, objects = [], set()
        for old, new, also in pairs:
            if old and subprocess.run(["git", "-C", repo, "merge-base", "--is-ancestor", old, new],
                                      check=False).returncode != 0:
                rules.hit("R", f"{old[:12]}..{new[:12]}", "old is not an ancestor of new: history was rewritten")
            less = [f"^{x}" for x in (old, also) if x]
            commits += git(repo, "rev-list", new, *less).decode().split()
            objects |= {line.split()[0] for line in git(repo, "rev-list", "--objects", new, *less).decode().splitlines()}
    scan_objects(rules, repo, commits, ident, objects, key_file=key_file, key_id=key_id)
    if mode != "seed":  # a range reads only what it adds: an allow row it doesn't use isn't stale
        rules.used = set(range(len(rules.allow)))
    return finish(rules)


if __name__ == "__main__":
    sys.exit(main())
