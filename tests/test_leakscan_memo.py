"""The leak scan's per-Rules memo finds what the uncached lookups found.

`Rules._private` keeps each lower-case word's entries and each joined span's entry for the life of one Rules. The
key is the word's lower-case bytes, so an `upper` entry, which hits only a word written in capitals, is held to each
word as written, not to the first spelling that filled the memo. `Rules.scan` keeps each line's findings, rule D's
aside, per (text, whether it is a commit message's): an @msg pattern hits a message and not the same text in a file,
and rule D reads the tree of each scan. And what the memos stand for can't change under them: the patterns, the
tables and the digests are read-only after __init__.
"""

import hashlib

import pytest

import leakscan


def entry(kind, token, label):
    return {"family": "internal", "kind": kind, "label": label, "length": len(token),
            "sha256": hashlib.sha256(token.encode()).hexdigest()}


PRIVATE = [entry("upper", "zenquoth", "an internal packet word"), entry("word", "marnox", "an internal word"),
           entry("name", "brindlecove", "a private repository"), entry("name", "thezorvane", "a domain phrase")]


def rules():
    return leakscan.Rules(patterns="", private=PRIVATE, allow="")


def found(r, text):
    return [(e["label"], t) for e, t in r._private(text)]


@pytest.mark.parametrize("first,then", [("zenquoth", "ZENQUOTH"), ("ZENQUOTH", "zenquoth")])
def test_an_upper_entry_is_held_to_each_word_as_written(first, then):
    r = rules()
    want = {"zenquoth": [], "ZENQUOTH": [("an internal packet word", "ZENQUOTH")]}
    assert found(r, first) == want[first]
    assert found(r, then) == want[then], "the memo served the first spelling's answer"


def test_a_word_seen_twice_and_a_span_seen_twice_hit_each_time():
    r = rules()
    text = "marnoxes brindlecoveish The Zor-vane"
    once = found(r, text)
    assert once == [("an internal word", "marnoxes"), ("a private repository", "brindlecoveish"),
                    ("a domain phrase", "The Zor vane")]
    # The words' hits come first and the joined spans' after, so twice over: both words twice, then both spans.
    assert found(r, text + " " + text) == once[:2] + once[:2] + once[2:] + once[2:]


def test_the_tables_are_read_only_after_init():
    r = rules()
    with pytest.raises(TypeError):
        r.words["0" * 64] = PRIVATE[0]
    with pytest.raises(TypeError):
        r.names[11]["0" * 64] = PRIVATE[2]
    with pytest.raises(TypeError):
        r.names[4] = {}


MSG = "privpath@msg\t/tmp/\n"
TEXT = "the log goes to /tmp/out"


@pytest.mark.parametrize("order", [("msg", "file"), ("file", "msg")])
def test_a_message_only_pattern_is_held_to_each_read_of_the_same_text(order):
    """The line memo's key holds whether the text is a commit message's: an @msg pattern hits the message and not
    the same text in a file, in either order."""
    r = leakscan.Rules(patterns=MSG, private=[], allow="")
    want = {"msg": [("privpath", "commit 1", "/tmp/")], "file": []}
    for kind in order:
        r.hits.clear()
        if kind == "msg":
            r.scan("commit 1", [], TEXT)
        else:
            r.scan("a.md:1", ["a.md"], TEXT, line=1)
        assert r.hits == want[kind], f"the memo served the other read's answer to the {kind}"


def test_rule_d_reads_the_tree_of_each_scan_not_the_first():
    """Rule D isn't memoized: the same line hits while the path it names is missing, and not once the tree has it."""
    r = leakscan.Rules(patterns="", private=[], allow="", contract_prefixes="contracts/data")
    text = "see contracts/data/new.json for the list"
    r.tree = {"contracts/data/old.json"}
    r.scan("a.md:1", ["a.md"], text, line=1)
    assert r.hits == [("D", "a.md:1", "contracts/data/new.json")]
    r.hits.clear()
    r.tree = {"contracts/data/old.json", "contracts/data/new.json"}
    r.scan("a.md:1", ["a.md"], text, line=1)
    assert r.hits == []


def test_the_patterns_and_the_digests_are_read_only_after_init():
    r = leakscan.Rules(patterns=MSG, private=PRIVATE, allow="")
    with pytest.raises((TypeError, AttributeError)):
        r.pats.append(("x", None))
    with pytest.raises(AttributeError):
        r.digests.add("0" * 64)


FIXED = ("pats", "names", "words", "digests", "_word_hits", "_span_hits", "_line_hits")


def test_a_table_rebound_after_a_warm_scan_is_refused():
    """A word added by rebinding `words` after a warm scan must not change the answer."""
    r = rules()
    text = "plinker and marnox"
    assert found(r, text) == [("an internal word", "marnox")]
    role = entry("word", "plinker", "an internal role")
    fresh = found(leakscan.Rules(patterns="", private=[*PRIVATE, role], allow=""), text)
    try:
        r.words = {**r.words, role["sha256"]: role}
    except AttributeError:
        return
    pytest.fail(f"words was rebound: the warm Rules answers {found(r, text)}, a fresh one {fresh}")


@pytest.mark.parametrize("name", FIXED)
def test_what_the_memos_stand_for_and_the_memos_cant_be_rebound_or_deleted(name):
    r = rules()
    found(r, "marnox")
    with pytest.raises(AttributeError):
        setattr(r, name, getattr(r, name))
    with pytest.raises(AttributeError):
        delattr(r, name)


def test_the_callers_list_changed_after_init_doesnt_reach_the_tables():
    """An entry changed from upper to word after a warm scan must not change either answer. Each entry is the
    Rules' own copy, so both answer as the list did at __init__."""
    private = [dict(e) for e in PRIVATE]
    r = leakscan.Rules(patterns="", private=private, allow="")
    assert found(r, "zenquoth") == []
    private[0]["kind"] = "word"
    assert found(r, "zenquoth") == found(r, "a zenquoth") == [], "the caller's change reached one answer, not the other"


def test_an_entry_in_the_tables_is_read_only():
    r = rules()
    with pytest.raises(TypeError):
        r.words[PRIVATE[0]["sha256"]]["kind"] = "word"
    with pytest.raises(TypeError):
        r.names[11][PRIVATE[2]["sha256"]]["kind"] = "word"


def test_twin_what_the_callers_set_is_set_freely():
    """scan_tree and the tree helpers set these on a Rules after __init__, as before."""
    r = rules()
    r.used, r.hits, r.show, r.tree = {1}, [("k", "w", "m")], True, {"contracts/data/a.json"}
    r.allow, r.commit, r.accept_merge_zone = [], "c", True
    assert (r.used, r.hits, r.show, r.tree) == ({1}, [("k", "w", "m")], True, {"contracts/data/a.json"})


# Through `scan` on one Rules, the second text after a first that would fill a looser key: the line memo
# keyed on the lowered text, and the span memo on a span's first four letters.
PAIR = [entry("upper", "zenquoth", "an internal packet word"), entry("name", "thezorvane", "a domain phrase")]


def hits(texts):
    r = leakscan.Rules(patterns="", private=PAIR, allow="")
    for n, t in enumerate(texts, 1):
        r.scan(f"a.md:{n}", ["a.md"], t, line=n)
    return [(where, match.split(" = ", 1)[1]) for _, where, match in r.hits]


@pytest.mark.parametrize("first, then", [("zenquoth here", "ZENQUOTH here"), ("ZENQUOTH here", "zenquoth here")])
def test_a_line_and_its_other_case_twin_are_each_read_through_scan(first, then):
    """The line memo's key is the line as written: an upper entry hits only the line in capitals, in either order."""
    want = [("a.md:1", "ZENQUOTH")] if first.startswith("Z") else [("a.md:2", "ZENQUOTH")]
    assert hits([first, then]) == want


def test_a_span_is_looked_up_by_all_its_letters():
    """A span that shares its first letters with a listed one is not it, and doesn't hide the listed one after it."""
    assert hits(["the zorvant here", "the zorvane here"]) == [("a.md:2", "the zorvane")]
    assert hits(["the zorvane here", "the zorvant here"]) == [("a.md:1", "the zorvane")]
