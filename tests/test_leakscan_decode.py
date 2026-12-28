"""Decoding defenses for blobs: base64, percent escapes, UTF-16, archives and binary pins."""

import base64
import bz2
import gzip
import io
import lzma
import zipfile

import pytest

import leakscan

PATTERNS = "secret\tSECRET[0-9]+\n"


def hits_for(data, *, patterns=PATTERNS, allow="", contract_prefixes=None):
    rules = leakscan.Rules(patterns=patterns, private=[], allow=allow, contract_prefixes=contract_prefixes)
    keys = {"a.txt": leakscan.blob_key(data)}
    leakscan.scan_tree(rules, keys, { "a.txt": data}.__getitem__)
    return rules


def has_secret(rules):
    return any(kind == "secret" and match == "SECRET42" for kind, _, match in rules.hits)


def test_base64_payload_is_decoded_and_scanned():
    data = base64.b64encode(b"value SECRET42 in a base64 blob")
    assert len(data) >= 24
    rules = hits_for(data)
    assert has_secret(rules)


def test_percent_escaped_payload_is_decoded_and_scanned():
    rules = hits_for(b"value%20SECRET42\n")
    assert has_secret(rules)


def test_utf16_le_payload_is_decoded_and_scanned():
    data = "value SECRET42\n".encode("utf-16-le")
    allow = f"binary\ta.txt\t{leakscan.blob_key(data)}\n"
    rules = hits_for(data, allow=allow)
    assert has_secret(rules)
    assert not any(kind == "binary" for kind, _, _ in rules.hits)


def test_binary_without_a_pin_fails_and_pinned_binary_is_still_scanned():
    data = "value SECRET42\n".encode("utf-16-le")
    rules = hits_for(data)
    assert any(kind == "binary" for kind, _, _ in rules.hits)
    assert has_secret(rules)


@pytest.mark.parametrize("how, compress", [
    ("gzip", gzip.compress),
    ("bz2", bz2.compress),
    ("xz", lzma.compress),
])
def test_archive_members_are_opened_and_scanned(how, compress):
    rules = hits_for(compress(b"value SECRET42\n"))
    assert any(how in where for _, where, _ in rules.hits)
    assert has_secret(rules)


def test_zip_members_are_opened_and_scanned():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("inner.txt", "value SECRET42\n")
    rules = hits_for(buf.getvalue())
    assert any("zip inner.txt" in where for _, where, _ in rules.hits)
    assert has_secret(rules)


def test_rule_d_base64_payload_is_scanned_when_prefixes_are_configured():
    data = base64.b64encode(b"see contracts/data/missing.json for details")
    rules = hits_for(data, patterns="", contract_prefixes="contracts/data")
    assert ("D", "a.txt:1 (base64)", "contracts/data/missing.json") in rules.hits


def test_rule_d_only_pass_finds_a_base64_cite():
    data = base64.b64encode(b"see contracts/data/missing.json for details")
    rules = leakscan.Rules(patterns="", private=[], allow="", contract_prefixes="contracts/data")
    rules.tree = leakscan.tree_paths({"contracts/data/present.json"})
    leakscan.scan_blob(rules, leakscan.blob_key(data), {"src/cite.txt"}, data, only={"D"})
    assert ("D", "src/cite.txt:1 (base64)", "contracts/data/missing.json") in rules.hits


def test_rule_d_is_disabled_without_contract_prefixes():
    rules = hits_for(b"see contracts/data/missing.json\n", patterns="")
    assert rules.hits == []


def test_rule_d_short_prefix_base64_cite_is_found_in_full_and_incremental_scans():
    # A 3-char prefix has no guaranteed base64 signature at byte offsets 1 and 2; the incremental D pass must fall
    # back to decoding base64 runs instead of skipping an unchanged blob.
    cite = b"IGFwaS9taXNzaW5nLmpzb24K"  # base64(" api/missing.json\n")
    data_map = {
        "src/cite.txt": cite,
        "api/other.json": b'{"other": 1}\n',
        "api/missing.json": b'{"gone": 1}\n',
    }
    keys = {path: leakscan.blob_key(data) for path, data in data_map.items()}
    now_keys = {path: key for path, key in keys.items() if path != "api/missing.json"}

    def scan(tree_keys, base=None):
        rules = leakscan.Rules(patterns="", private=[], allow="", contract_prefixes="api")
        leakscan.scan_tree(rules, tree_keys, data_map.__getitem__, base)
        return rules.hits

    assert ("D", "src/cite.txt:1 (base64)", "api/missing.json") in scan(now_keys)
    assert ("D", "src/cite.txt:1 (base64)", "api/missing.json") in scan(now_keys, keys)
