"""Rule compilation and matching primitives for leakscan."""

import base64
import fnmatch
import hashlib
import json
import re
from types import MappingProxyType

BASE64_RUN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
# Rule D is opt-in: with contract_prefixes, a path under one of those prefixes written in a file must name a path
# of the tree being published (seed, range, prepush, tree scan).
CONTRACT_PREFIXES = ("contracts/data", "contracts/schemas", "contracts/proto", "contracts/wire")
EXACT_ROW = re.compile(r"[^*?\[\]]+:[1-9]\d*")
DIGEST = re.compile(r"(?<![0-9A-Fa-f])[0-9A-Fa-f]{64}(?![0-9A-Fa-f])")
PERCENT = re.compile(r"%[0-9A-Fa-f]{2}")
_TOKEN_BYTES = re.compile(rb"[A-Za-z0-9]+")
_TOKEN_STR = re.compile(r"[A-Za-z0-9]+")
_ARCHIVE_MAGICS = (b"\x1f\x8b", b"\xfd7zXZ\0", b"BZh", b"PK\x03\x04")
_BASE64_RUN_BYTES = re.compile(BASE64_RUN.pattern.encode())
GITLINK = "gitlink"  # scan_tree's key for a submodule entry


def normalize_prefixes(prefixes):
    """A usable tuple of path prefixes from a CSV string or an iterable; empty means rule D is disabled."""
    if not prefixes:
        return ()
    if isinstance(prefixes, str):
        prefixes = prefixes.split(",")
    out = []
    for p in prefixes:
        p = str(p).strip().strip("/")
        while p.startswith("./"):
            p = p[2:]
        if p and p not in out:
            out.append(p)
    return tuple(out)


def contract_pattern(prefixes):
    """The compiled rule-D matcher for `prefixes`, or None when rule D is disabled."""
    prefixes = normalize_prefixes(prefixes)
    if not prefixes:
        return None
    alt = "|".join(re.escape(p) for p in sorted(prefixes, key=len, reverse=True))
    return re.compile(rf"(?<![\w/.-])(?:{alt})/[\w-][\w.-]*(?:/[\w-][\w.-]*)*")


CONTRACT_PATH = contract_pattern(CONTRACT_PREFIXES)


def b64_prefix_sigs(prefixes):
    """Base64 substrings that appear in any standard base64 encoding of a listed prefix, at any byte alignment.
    Returns None when any prefix has no guaranteed signature for some alignment (0, 1 or 2), so callers fall back
    to decoding every eligible base64 run instead of skipping unchanged blobs."""
    prefixes = normalize_prefixes(prefixes)
    if not prefixes:
        return ()
    sigs = set()
    for p in prefixes:
        raw = p.encode("utf-8")
        if len(raw) < 3:
            return None
        for r in range(3):
            enc = base64.b64encode(b"\0" * r + raw + b"\0\0")
            g_start = 0 if r == 0 else 1
            g_end = (r + len(raw) - 3) // 3
            if g_end < g_start:
                return None
            sig = enc[4 * g_start:4 * (g_end + 1)]
            if not sig:
                return None
            sigs.add(sig)
    return tuple(sorted(sigs))

def _lines(text):
    return [line.rstrip("\n") for line in text.splitlines(keepends=True)]


_MISS = object()


class Rules:
    # What the scan's memos stand for, and the memos themselves: each is set once, in __init__, and never rebound or
    # deleted after (`__setattr__`). The rest (used, hits, show, tree, allow, commit, ...) the callers set freely.
    FIXED = frozenset({
        "pats", "names", "words", "digests", "_word_hits", "_span_hits", "_line_hits",
        "_word_lengths", "_min_name_len", "_max_name_len", "_words_bin", "_names_bin",
        "_non_msg_pats", "_msg_pats", "contract_prefixes", "contract_re", "contract_b64_sigs",
    })

    def __setattr__(self, name, value):
        if name in Rules.FIXED and name in self.__dict__:
            raise AttributeError(f"Rules.{name} is fixed after __init__: the scan's memos stand for it")
        object.__setattr__(self, name, value)

    def __delattr__(self, name):
        if name in Rules.FIXED:
            raise AttributeError(f"Rules.{name} is fixed after __init__: the scan's memos stand for it")
        object.__delattr__(self, name)

    def __init__(self, d=None, *, patterns=None, private=None, allow=None, contract_prefixes=None):
        """The rules in dir `d`, or given as texts and a list: `patterns` and `allow` replace patterns.tsv and
        allow.tsv, `private` replaces private.json's list, and `contract_prefixes` (a comma-separated string or
        an iterable of path prefixes) enables rule D for those prefixes."""
        if patterns is None:
            with open(f"{d}/patterns.tsv", encoding="utf-8") as f:
                patterns = f.read()
        self.pats = tuple((k, re.compile(r, re.IGNORECASE)) for k, r in
                          (line.rstrip("\n").split("\t", 1) for line in _lines(patterns)
                           if line.strip() and not line.startswith("#")))
        if private is None:
            with open(f"{d}/private.json", encoding="utf-8") as f:
                priv = json.load(f)
        else:
            priv = private
        # The floor: a token under 4 characters reverses from its hash at once, so it hides nothing: it is
        # written as a shape in patterns.tsv, and the list refuses it.
        short = [i + 1 for i, e in enumerate(priv) if not isinstance(e.get("length"), int) or e["length"] < 4]
        if short:
            raise SystemExit(f"private.json: entries {short} are under 4 characters; write them as shapes")
        # Each entry is this object's own read-only copy: a change to the caller's list after this point can't reach
        # the tables, and so can't leave a memo stale. Hits keep the entries' strings, never an entry.
        priv = [MappingProxyType(dict(e)) for e in priv]
        # rule H: the list itself never ships. A blob holding one of its digests is a copy (or part) of it.
        self.digests = frozenset(e["sha256"] for e in priv)
        # name: matched inside any word or run of neighbouring words (so plurals, `x_pool`, `X.rs`);
        # word: matched as a whole word, or the word less a final s/es (short tokens, where inside-a-word is noise);
        # upper: as word, but only when written in capitals (a packet word that is common in lower case).
        names, words = {}, {}
        for e in priv:
            (names.setdefault(e["length"], {}) if e["kind"] == "name" else words)[e["sha256"]] = e
        # What `_private` finds in one lower-case word, and in one run of joined letters, depends on those bytes and
        # on the two tables above alone, so each is looked up once per Rules; and what every rule but D finds in one
        # line depends on its text, whether it is a commit message's, the patterns, the tables and the digests alone
        # (`_line_finds`), so each distinct line is read once (a tree's lines repeat about five times over). These
        # memos live and die with this object: nothing is kept on disk or shared with another Rules. A rule changed
        # after this point would leave them stale, so from here a write raises: the patterns are a tuple, the digests
        # a frozenset, the tables and each entry in them read-only mappings, and no one of them, nor a memo, can be
        # rebound or deleted.
        self.names = MappingProxyType({n: MappingProxyType(table) for n, table in names.items()})
        self.words = MappingProxyType(words)
        self._words_bin = MappingProxyType({bytes.fromhex(h): e for h, e in words.items()})
        self._names_bin = MappingProxyType({
            n: MappingProxyType({bytes.fromhex(h): e for h, e in table.items()})
            for n, table in names.items()
        })
        self._word_lengths = frozenset(e["length"] for e in priv if e["kind"] != "name")
        self._min_name_len = min(self.names, default=0)
        self._max_name_len = max(self.names, default=0)
        self._non_msg_pats = tuple((k, rx) for k, rx in self.pats if not k.endswith("@msg"))
        self._msg_pats = tuple((k.removesuffix("@msg"), rx) for k, rx in self.pats)
        self._word_hits, self._span_hits, self._line_hits = {}, {}, {}
        self.contract_prefixes = normalize_prefixes(contract_prefixes)
        self.contract_re = contract_pattern(self.contract_prefixes)
        self.contract_b64_sigs = b64_prefix_sigs(self.contract_prefixes)
        if allow is None:
            with open(f"{d}/allow.tsv", encoding="utf-8") as f:
                allow = f.read()
        self.allow, self.allow_lines = [], []  # the rows, and each row's line in allow.tsv
        for n, line in enumerate(_lines(allow), 1):
            if line.strip() and not line.startswith("#"):
                self.allow.append(tuple(line.split("\t", 2)))
                self.allow_lines.append(n)
        # an EXACT row is `<path>:<line>` with no glob character; it matches that line only, byte-fixed
        self.exact = {i: g for i, (k, g, s) in enumerate(self.allow) if EXACT_ROW.fullmatch(g)}
        self.used, self.hits, self.show, self.tree = set(), [], False, None
        self.accept_merge_zone = False

    def _row_fits(self, i, kind, match, p, line, listed=False, is_path=False):
        k, g, s = self.allow[i]
        if k.endswith("@path"):
            if not is_path or k[:-5] != kind:
                return False
        elif k != kind:
            return False
        if s.startswith("sha256:"):  # a listed token's row holds its digest: only a private.json hit can fit it
            if not listed:
                return False
            match = "sha256:" + hashlib.sha256((match if i in self.exact else match.lower()).encode()).hexdigest()
        if i in self.exact:  # an exact row: this file, this line of its plain text, the same bytes
            return line is not None and g == f"{p}:{line}" and s == match
        same = s == match if kind == "product" else s.lower() == match.lower()
        return same and fnmatch.fnmatchcase(p, g)

    def _allowed(self, kind, match, paths, line=None, listed=False, is_path=False):
        if not paths:
            return None
        rows = []
        for p in paths:  # a blob at several paths is allowed only when every path is
            i = next((i for i in range(len(self.allow)) if self._row_fits(i, kind, match, p, line, listed, is_path)), None)
            if i is None:
                return None
            rows.append(i)
        return rows

    def _word(self, w):
        """For one lower-case word `w` (bytes): the word-list entries its forms hit (itself, less a final s, less a
        final es), in the order they are tried, and then the name-list entries inside it, by length and place. The
        `upper` entries among the first are kept here; the caller holds them to the word as written."""
        found = self._word_hits.get(w)
        if found is None:
            sha256 = hashlib.sha256
            forms = []
            word_lengths = self._word_lengths
            if word_lengths:
                words_bin = self._words_bin
                for cand in {w, w[:-1] if w.endswith(b"s") else w, w[:-2] if w.endswith(b"es") else w}:
                    if len(cand) in word_lengths:
                        e = words_bin.get(sha256(cand).digest())
                        if e:
                            forms.append(e)
            inside = []
            lw = len(w)
            if self._min_name_len and lw >= self._min_name_len:
                for length, table in self._names_bin.items():
                    if lw >= length:
                        for i in range(lw - length + 1):
                            e = table.get(sha256(w[i:i + length]).digest())
                            if e:
                                inside.append(e)
            found = self._word_hits[w] = (tuple(forms), tuple(inside))
        return found

    def _private(self, text):
        if not self.words and not self.names:
            return []
        raw = text.encode("utf-8", "replace")
        out = []
        tokens = _TOKEN_BYTES.findall(raw)
        words = [t.lower() for t in tokens]
        word_hits = self._word_hits
        _word = self._word
        for t, w in zip(tokens, words):
            found = word_hits.get(w)
            if found is None:
                found = _word(w)
            forms, inside = found
            if forms:
                for e in forms:
                    if e["kind"] != "upper" or t.isupper():
                        out.append((e, t.decode()))
            if inside:
                for e in inside:
                    out.append((e, t.decode()))
        nw = len(words)
        max_len = self._max_name_len
        if nw > 1 and max_len:  # a name split over neighbouring words, as "a b" or "a-b"
            names_bin = self._names_bin
            span_hits = self._span_hits
            sha256 = hashlib.sha256
            lens = [len(w) for w in words]
            for i in range(nw - 1):
                total = lens[i]
                if total >= max_len:
                    continue
                for j in range(i + 1, nw):
                    total += lens[j]
                    if total > max_len:
                        break
                    table = names_bin.get(total)
                    if table is not None:
                        letters = b"".join(words[i:j + 1])
                        e = span_hits.get(letters, _MISS)
                        if e is _MISS:
                            e = span_hits[letters] = table.get(sha256(letters).digest())
                        if e:
                            out.append((e, " ".join(t.decode() for t in tokens[i:j + 1])))
        return out

    def _line_finds(self, text, msg):
        """What every rule but D finds in one text, in the order `scan` reports it: the patterns' matches (the @msg
        ones too when `msg`, a commit message's text) and the private list's hits, then the private list's digests.
        Kept per (text, msg) for this Rules: nothing else it reads can change."""
        key = (text, msg)
        found = self._line_hits.get(key)
        if found is None:
            pats = self._msg_pats if msg else self._non_msg_pats
            before = tuple([(k, m.group(0)) for k, rx in pats for m in rx.finditer(text)]
                           + [(e["family"], e["label"] + " = " + t) for e, t in self._private(text)])
            if self.digests and len(text) >= 64:
                after = tuple(("H", "a digest of the private list") for m in DIGEST.finditer(text)
                              if m.group(0).lower() in self.digests)
            else:
                after = ()
            found = self._line_hits[key] = (before, after)
        return found

    def scan(self, where, paths, text, line=None, only=None, is_path=False):
        """Every rule on one text. `only` = {"D"}: rule D alone (scan_tree's pass after the tree's paths change)."""
        before, after = ((), ()) if only else self._line_finds(text, paths == [])
        has_d = bool(self.tree and paths and self.contract_re
                     and any(p in text for p in self.contract_prefixes))
        if not before and not after and not has_d:
            return
        found = list(before)
        if has_d:
            found += [("D", m.group(0).rstrip(".")) for m in self.contract_re.finditer(text)
                      if m.group(0).rstrip(".") not in self.tree]
        found += after
        for kind, match in found:
            key = match.split(" = ", 1)[-1]
            rows = self._allowed(kind, key, paths, line, listed=key != match, is_path=is_path)
            if rows is None:
                self.hits.append((kind, where, match))
            else:
                self.used.update(rows)

    def hit(self, kind, where, what):
        self.hits.append((kind, where, what))
