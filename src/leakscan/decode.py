"""Blob decoding and tree-path filtering helpers for leakscan."""

import base64
import bz2
import fnmatch
import gzip
import hashlib
import io
import lzma
import zipfile

from .rules import (
    _ARCHIVE_MAGICS,
    _BASE64_RUN_BYTES,
    _TOKEN_STR,
    BASE64_RUN,
    EXACT_ROW,
    PERCENT,
)


def decoded(data, depth=0, b64_sigs=None):
    """(how, text) views of a blob: UTF-8 always; for a binary, UTF-16 and any archive member; base64/%-escapes.
    With `b64_sigs`, base64 runs are decoded only where the bytes they're read from (the blob's, or an archive
    member's) hold one of those byte strings."""
    views = [("", data.decode("utf-8", "replace"))]
    if b"\0" in data:
        views += [(" (utf-16le)", data.decode("utf-16-le", "replace")), (" (utf-16be)", data.decode("utf-16-be", "replace"))]
    if depth < 3:
        for magic, how, fn in ((b"\x1f\x8b", "gzip", gzip.decompress), (b"\xfd7zXZ\0", "xz", lzma.decompress),
                               (b"BZh", "bz2", bz2.decompress)):
            if data.startswith(magic):
                try:
                    views += [(f" ({how}){h}", t) for h, t in decoded(fn(data)[:1 << 24], depth + 1, b64_sigs)]
                except (OSError, EOFError, ValueError, lzma.LZMAError):
                    views.append((f" ({how})", "?undecodable"))
        if data.startswith(b"PK\x03\x04"):
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as z:
                    for n in z.namelist():
                        views.append((" (zip name)", n))
                        views += [(f" (zip {n}){h}", t) for h, t in decoded(z.read(n)[:1 << 24], depth + 1, b64_sigs)]
            except zipfile.BadZipFile:
                pass
    text = views[0][1]
    runs = BASE64_RUN.finditer(text) if b64_sigs is None or any(sig in data for sig in b64_sigs) else ()
    for m in runs:
        try:
            b = base64.b64decode(m.group(0) + "=" * (-len(m.group(0)) % 4))
        except ValueError:
            continue
        if b and sum(32 <= c < 127 or c in (9, 10, 13) for c in b) >= 0.9 * len(b):
            views.append((" (base64)", b.decode("ascii", "replace")))
    if "%" in text and PERCENT.search(text):
        from urllib.parse import unquote
        views.append((" (%-escaped)", unquote(text)))
    return views

def _may_have_contract_path(rules, data):
    """False only when no view of `decoded(data)` can contain one of the configured contract prefixes."""
    if rules.contract_re is None:
        return False
    if any(p.encode("utf-8") in data for p in rules.contract_prefixes):
        return True
    sigs = rules.contract_b64_sigs
    return (b"\0" in data or b"%" in data or data.startswith(_ARCHIVE_MAGICS)
            or (any(sig in data for sig in sigs) if sigs else bool(_BASE64_RUN_BYTES.search(data))))


def scan_blob(rules, sha, ps, data, only=None):
    """Rule B (with the binary pin) on one blob found at the paths `ps`; its hits are placed at the first path."""
    sorted_ps = sorted(ps)
    p0 = sorted_ps[0]
    if only == {"D"}:
        if not rules.tree or not sorted_ps or not _may_have_contract_path(rules, data):
            return
        # with complete base64 signatures, decode base64 only in blobs that hold one; otherwise decode unfiltered
        for how, text in decoded(data, b64_sigs=(rules.contract_b64_sigs or None)):
            if not any(p in text for p in rules.contract_prefixes):
                continue
            for m in rules.contract_re.finditer(text):
                match = m.group(0).rstrip(".")
                if match not in rules.tree:
                    n = text.count("\n", 0, m.start()) + 1
                    rows = rules._allowed("D", match, sorted_ps, n if how == "" else None, listed=False)
                    if rows is None:
                        rules.hits.append(("D", f"{p0}:{n}{how}", match))
                    else:
                        rules.used.update(rows)
        return
    if b"\0" in data and not only:
        rows = rules._allowed("binary", sha, ps)
        if rows is None:
            rules.hit("binary", p0, f"blob {sha[:12]} is binary and no allow row pins this path and sha")
        else:
            rules.used.update(rows)
    for how, text in decoded(data):
        for n, line in enumerate(text.split("\n"), 1):
            rules.scan(f"{p0}:{n}{how}", sorted_ps, only=only, text=line, line=n if how == "" else None)

def blob_key(data):
    """Git's blob id of `data`: a `binary` allow row pins it, and equal files share one scan."""
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def tree_paths(paths):
    """The paths and every folder above them: the published tree's paths, which rule D's cites must name."""
    out = set()
    for p in paths:
        parts = p.split("/")
        out.update("/".join(parts[:i]) for i in range(1, len(parts) + 1))
    return out


def _row_paths(row, paths):
    """The paths of `paths` an allow row can apply to."""
    k, g, s = row
    if EXACT_ROW.fullmatch(g):
        g = g.rsplit(":", 1)[0]
        return [p for p in paths if p == g]
    return [p for p in paths if fnmatch.fnmatchcase(p, g)]


def _may_use(rules, row, key, data, views):
    """Whether the blob `key` could hold a hit this row excuses: False only when it surely can't, so scan_tree skips
    it. A hit's match is a substring of a line of one of the blob's views (a shape's, or a whole token), or a
    listed name's neighbouring tokens of one line joined by a space; a `binary` row's match is the blob's key."""
    k, g, s = row
    if k == "binary":
        return s == key and b"\0" in data
    if not s.startswith("sha256:"):
        if any(s.lower() in low for _, low in views):
            return True
        if " " not in s:
            return False
    longest, hashed = max(rules.names, default=0), s.startswith("sha256:")
    want = {s} if hashed else {s, s.lower()}
    for text, _ in views:
        for line in text.split("\n"):
            tokens = _TOKEN_STR.findall(line)  # as _private reads a line: ASCII letters and digits
            for i in range(len(tokens)):
                joined, letters = tokens[i], len(tokens[i])
                for j in range(i + 1, len(tokens) + 1):
                    if j > i + 1:
                        joined, letters = joined + " " + tokens[j - 1], letters + len(tokens[j - 1])
                        if letters > longest:
                            break
                    for cand in (joined, joined.lower()):
                        if cand in want or hashed and "sha256:" + hashlib.sha256(cand.encode()).hexdigest() in want:
                            return True
    return False


def _surely_unused(row, data):
    """True only when _may_use is False for a blob of bytes `data`, told without building its views: a space-free
    plain-text row, and a blob whose one view is its own ASCII text (no NUL, `%`, archive magic or base64 run)
    that doesn't hold the match."""
    k, _, s = row
    return (k != "binary" and not s.startswith("sha256:") and " " not in s and data.isascii()
            and b"\0" not in data and b"%" not in data and not data.startswith(_ARCHIVE_MAGICS)
            and s.lower().encode() not in data.lower() and not _BASE64_RUN_BYTES.search(data))
