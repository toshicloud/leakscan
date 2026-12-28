# leakscan

Zero-dependency Python 3.11+ public-repository leak scanner and signed allowlist verifier.

`leakscan` scans a repository's commits, trees, blobs, messages, branch names and PR text for leaked secrets,
private names, internal paths and public-shape leaks. It uses only the Python standard library at runtime.

## Install

```sh
python3 -m pip install .
```

Or run from a checkout without installing:

```sh
PYTHONPATH=src python3 -m leakscan --help
```

## Usage

```sh
leakscan seed    <repo> <rules-dir> <identity> [branch=main]
leakscan range   <repo> <rules-dir> <identity> <old> <new>
leakscan prepush <repo> <rules-dir> <identity> [--branches <remote-main-sha> | --remote <remote>]
leakscan text    <rules-dir> <label>
leakscan identity <repo> <rules-dir> <identity> <commit>...
```

- `seed` checks that the repository has exactly `refs/heads/<branch>`, scans all commits and blobs it publishes,
  and scans tag objects.
- `range <old> <new>` scans every commit and blob added by the range and fails if `<old>` is not an ancestor of
  `<new>` (a history rewrite).
- `prepush` reads git's pre-push lines on stdin (`<local ref> <local sha> <remote ref> <remote sha>`). Only
  `refs/heads/main` (and, with `--branches` or `--remote`, other `refs/heads/*` branches) may be pushed.
  `--remote <remote>` asks the remote for its main via `git ls-remote <remote> refs/heads/main`; the reported
  commit must be present in `<repo>`.
- `text <rules-dir> <label>` scans text from stdin (a branch name, PR title/body, merge message).
- `identity <repo> <rules-dir> <identity> <commit>...` runs rules I and Z alone on the named commits.
- An identity of `-` is read from the `LEAK_IDENT` environment variable, so a personal email address never
  appears in argv or logs.

### Options

| Flag | Meaning |
| --- | --- |
| `--show` | Print each match in full (including private tokens). Never use in CI logs. |
| `--accept-merge-zone` | Allow a GitHub web merge to carry a non-UTC zone (rule Z) when its `gpgsig` verifies offline against the pinned key. |
| `--contract-prefixes <csv>` | Enable optional rule D for these path prefixes, e.g. `contracts/data,contracts/schemas,contracts/proto,contracts/wire`. Off by default. |
| `--gpg-key <path>` | Override the pinned OpenPGP key file used by `--accept-merge-zone` (default: bundled `keys/github-web-flow.gpg`); must not be empty. |
| `--merge-key-id <hex>` | Override the pinned primary key fingerprint used by `--accept-merge-zone` (16, 32, 40 or 64 hex characters). |
| `--allowlist <path>` | Read allow rows from this file instead of `<rules-dir>/allow.tsv`. |
| `-h`, `--help` | Show usage. |

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Clean: no hits and no stale allow rows. |
| `1` | Hits found, stale allow rows found, or a signature/identity/zone rule failed. |
| `2` | Invalid command line usage. |

## Rules directory format

The rules directory contains three files:

- `patterns.tsv`: public shapes only, one `kind<TAB>regex` per line (compiled case-insensitive).
  A `kind@msg` pattern applies only to commit messages, tag text and `text` mode.
  `(?-i:...)` keeps a shape case-sensitive. Lines starting with `#` and blank lines are ignored.
- `private.json`: a JSON list of private-token entries, each with `family`, `kind` (`word`, `name` or
  `upper`), `label`, `length` and `sha256` (the sha256 of the lowercased token). Entries under 4 characters
  are refused because they reverse from their hash at once; write those as shapes in `patterns.tsv`.
- `allow.tsv`: allow rows `kind<TAB>path glob<TAB>match`. A row no hit uses is reported stale. The special
  kind `binary` pins a binary path to its blob sha; pinned binaries are still scanned in full. `<kind>@path`
  excuses only a path hit (rule P). An exact row names `<path>:<line>` (no glob) and excuses only a byte-equal
  match on that line of the file's plain text. A match written `sha256:<64 hex>` holds a listed token's digest
  instead of the token. `product` rows are compared byte-fixed; other rows are case-insensitive.

## Rules

- **R** (seed) the refs are exactly `refs/heads/<branch>`; `rev-list --all` equals `rev-list <branch>`; tag
  objects are scanned. (range) `<old>` must be an ancestor of `<new>`.
- **I** every author is the expected identity. Every committer is the expected identity, except GitHub's merge
  committer `GitHub <noreply@github.com>`, allowed only on a commit with exactly two parents and a `gpgsig`
  header. No other headers are allowed. The `gpgsig` text is scanned. Duplicate author, committer or `gpgsig`
  headers are findings.
- **Z** every commit date is `+0000`. `--accept-merge-zone` exempts a GitHub web merge's zone only when its
  `gpgsig` verifies offline against the pinned primary key; a missing `gpg`, a missing key file, a failed
  signature or a signature by another key is a finding, never a pass.
- **M** every commit message is scanned. **P** every path of every commit's tree is scanned; a gitlink (submodule)
  fails.
- **B** every added blob is scanned as UTF-8, and when binary also as UTF-16 LE/BE; gzip, xz, bz2 and zip members
  are opened and scanned; base64 runs (24+ chars) and `%` escapes are decoded and scanned. Every binary blob needs
  a `binary` allow row naming its path and blob sha.
- **D** optional (`--contract-prefixes`): a path under one of the configured prefixes written in a blob must name
  a path of the published tree.
- **H** no blob, message or text may hold a digest from `private.json`.

## Library API

```python
import leakscan

rules = leakscan.Rules("rules", contract_prefixes="contracts/data,contracts/schemas")
scanned = leakscan.scan_tree(rules, {"src/a.py": leakscan.blob_key(b"text")}, lambda p: b"text")
print(rules.hits, rules.used)
```

Main entry points: `leakscan.Rules`, `leakscan.scan_tree`, `leakscan.blob_key`, `leakscan.decoded`,
`leakscan.github_signed`, and `leakscan.cli.main`.

## License

Apache-2.0 OR MIT.
