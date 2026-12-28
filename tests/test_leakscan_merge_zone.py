"""Merge-zone verification proofs (`--accept-merge-zone`) for leakscan.

Forged commits (each a plant that must fail) and real OpenPGP-signed web merges (twins that pass with the switch
and fail without it), using temporary keys and repositories.
"""

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

import pytest
from _leakscan_helpers import (
    SEED,
    cli,
    found,
    leakscan,
    make_rules_dir,
    make_seed,
    push,
    raw_commit,
    remote_with,
    web_merge,
)


@pytest.fixture
def rules_dir(tmp_path):
    return make_rules_dir(tmp_path)


@pytest.fixture
def seed(tmp_path):
    return make_seed(tmp_path)


GH = "GitHub <noreply@github.com>"
ON = "--accept-merge-zone"

JUNK_PGP = "gpgsig -----BEGIN PGP SIGNATURE-----\n \n not a signature at all\n -----END PGP SIGNATURE-----\n"
NOT_PGP = "gpgsig x\n"
SSH_SIG = "gpgsig -----BEGIN SSH SIGNATURE-----\n U1NIU0lHAAAAAQ\n -----END SSH SIGNATURE-----\n"


def _gpg(args, env, **kw):
    return subprocess.run(["gpg", "--batch", "--no-tty", "--no-auto-key-retrieve",
                           "--no-permission-warning", *args], env=env, capture_output=True, **kw)


@pytest.fixture(scope="session")
def gpg_key(tmp_path_factory):
    """A temporary signing key, its exported public key file, and its primary fingerprint."""
    if shutil.which("gpg") is None:
        pytest.skip("gpg is not installed")
    # Keep GNUPGHOME under /tmp so macOS's 104-byte Unix socket path limit is never hit.
    temp_root = "/tmp" if os.path.isdir("/tmp") and os.access("/tmp", os.W_OK) else None
    tmpdir = tempfile.TemporaryDirectory(dir=temp_root, prefix="lsgpg-")
    home = Path(tmpdir.name)
    os.chmod(home, 0o700)
    env = {**os.environ, "GNUPGHOME": str(home), "LC_ALL": "C"}
    try:
        gen = _gpg(["--pinentry-mode", "loopback", "--passphrase", "", "--quick-gen-key",
                    "Test Signer <signer@example.com>", "ed25519", "sign", "never"], env)
        if gen.returncode != 0:
            pytest.fail(f"gpg --quick-gen-key failed ({gen.returncode}): "
                        f"{gen.stderr.decode('utf-8', 'replace')}")
        exp = _gpg(["--export"], env)
        if exp.returncode != 0:
            pytest.fail(f"gpg --export failed ({exp.returncode}): "
                        f"{exp.stderr.decode('utf-8', 'replace')}")
        key_file = Path(tmp_path_factory.mktemp("key")) / "test-key.gpg"
        key_file.write_bytes(exp.stdout)
        listing = _gpg(["--with-colons", "--list-keys"], env, text=True)
        if listing.returncode != 0:
            pytest.fail(f"gpg --list-keys failed ({listing.returncode}): {listing.stderr}")
        fpr = next((line.split(":")[9] for line in listing.stdout.splitlines()
                    if line.startswith("fpr:")), None)
        if not fpr:
            pytest.fail("gpg --list-keys returned no fingerprint")
        yield {"home": home, "env": env, "key_file": key_file, "fpr": fpr}
    finally:
        try:
            subprocess.run(["gpgconf", "--homedir", str(home), "--kill", "gpg-agent"],
                           capture_output=True, check=False)
        except OSError:
            pass
        tmpdir.cleanup()

def sign_payload(gpg_key, payload):
    out = _gpg(["--pinentry-mode", "loopback", "--passphrase", "", "--detach-sign", "--armor"],
               gpg_key["env"], input=payload, check=True)
    return out.stdout.decode()


def gpgsig_header(gpg_key, payload=b"standin payload\n"):
    armor = sign_payload(gpg_key, payload)
    return "gpgsig " + armor.rstrip("\n").replace("\n", "\n ") + "\n"


def put_object(repo, data):
    """Write commit bytes as they are: --literally, so git's own format check can't stop a forgery."""
    out = subprocess.run(["git", "-C", str(repo.path), "hash-object", "-t", "commit", "-w", "--literally", "--stdin"],
                         input=data, capture_output=True, check=True)
    return out.stdout.decode().strip()


def hand_merge(seed, committer, zone="+0100", gpgsig=None, author=SEED,
               msg="Merge pull request #3 from acme/x", parents=None, author_zone=None):
    tree = seed.git("rev-parse", "HEAD^{tree}")
    ps = parents or [seed.second, seed.first]
    text = f"tree {tree}\n" + "".join(f"parent {p}\n" for p in ps)
    text += f"author {author} 1795108446 {author_zone or zone}\ncommitter {committer} 1795108446 {zone}\n"
    sha_ = put_object(seed, (text + (gpgsig or "") + "\n" + msg + "\n").encode())
    seed.git("update-ref", "refs/heads/main", sha_)
    return sha_


def signed_commit(seed, gpg_key, *, committer=GH, zone="+0100", author=SEED, msg="Merge pull request #3 from acme/x",
                  parents=None, author_zone=None, signed=True):
    """A web merge (or any commit) signed over its own payload with the temporary key."""
    tree = seed.git("rev-parse", "HEAD^{tree}")
    ps = parents or [seed.second, seed.first]
    headers = f"tree {tree}\n" + "".join(f"parent {p}\n" for p in ps)
    headers += f"author {author} 1795108446 {author_zone or zone}\ncommitter {committer} 1795108446 {zone}\n"
    msg_line = msg + "\n"
    gpgsig = ""
    if signed:
        payload = (headers + "\n" + msg_line).encode()
        gpgsig = gpgsig_header(gpg_key, payload)
    sha_ = put_object(seed, (headers + gpgsig + "\n" + msg_line).encode())
    seed.git("update-ref", "refs/heads/main", sha_)
    return sha_


def seed_on(seed, rules_dir, *args, env=None):
    return cli("seed", seed.path, rules_dir, SEED, ON, *args, env=env)


def signed_seed_on(seed, rules_dir, gpg_key, *args, env=None):
    return seed_on(seed, rules_dir, "--gpg-key", gpg_key["key_file"], "--merge-key-id", gpg_key["fpr"],
                   *args, env=env)


def test_bundled_github_key_file_exists_and_imports():
    if shutil.which("gpg") is None:
        pytest.skip("gpg is not installed")
    assert leakscan.GITHUB_KEY_FILE.is_file()
    with tempfile.TemporaryDirectory(prefix="leakscan-key-") as home:
        env = {**os.environ, "GNUPGHOME": home, "LC_ALL": "C"}
        assert _gpg(["--import", str(leakscan.GITHUB_KEY_FILE)], env, check=True).returncode == 0
        listing = _gpg(["--with-colons", "--list-keys"], env, check=True, text=True).stdout
        fprs = {line.split(":")[9].upper() for line in listing.splitlines() if line.startswith("fpr:")}
    assert leakscan.GITHUB_MERGE_KEY.upper() in fprs


def test_merge_zone_a_verified_merge_passes_only_with_the_switch(seed, rules_dir, gpg_key):
    # the twin of every forgery below: a real OpenPGP signature from the pinned key
    signed_commit(seed, gpg_key, committer=GH, zone="+0100")
    assert found(cli("seed", seed.path, rules_dir, SEED), "Z", "web merge committer date")
    assert found(seed_on(seed, rules_dir), "Z", "")
    assert signed_seed_on(seed, rules_dir, gpg_key)[0] == 0


def test_merge_zone_a_rotated_key_is_a_finding_that_names_it(seed, gpg_key):
    # sign the actual payload to get a valid signature by the temporary key
    headers = (f"tree {'1' * 40}\nparent {'2' * 40}\nparent {'3' * 40}\n"
               f"author {SEED} 1795108446 +0100\ncommitter {GH} 1795108446 +0100\n")
    msg = "Merge pull request #3 from acme/x\n"
    payload = (headers + "\n" + msg).encode()
    data = (headers + gpgsig_header(gpg_key, payload) + "\n" + msg).encode()
    wrong_id = "0" * 40
    why = leakscan.github_signed(data, key_file=gpg_key["key_file"], key_id=wrong_id)
    assert f"signed by key {gpg_key['fpr']}" in why and "rotated" in why
    assert leakscan.github_signed(data, key_file=gpg_key["key_file"], key_id=gpg_key["fpr"]) == ""


def test_merge_zone_a_missing_key_file_is_a_finding(tmp_path, gpg_key):
    headers = (f"tree {'1' * 40}\nparent {'2' * 40}\nparent {'3' * 40}\n"
               f"author {SEED} 1795108446 +0100\ncommitter {GH} 1795108446 +0100\n")
    msg = "Merge pull request #3 from acme/x\n"
    data = (headers + gpgsig_header(gpg_key, (headers + "\n" + msg).encode()) + "\n" + msg).encode()
    assert "missing" in leakscan.github_signed(data, key_file=tmp_path / "gone.gpg", key_id=gpg_key["fpr"])


def test_merge_zone_a_merge_with_no_gpg_fails(seed, rules_dir, tmp_path, gpg_key):
    # a missing verifier is a finding, never a pass: PATH holds git and nothing else
    signed_commit(seed, gpg_key, committer=GH, zone="+0100")
    only_git = tmp_path / "bin"
    only_git.mkdir()
    (only_git / "git").symlink_to(subprocess.run(["sh", "-c", "command -v git"], capture_output=True,
                                                 text=True, check=True).stdout.strip())
    result = signed_seed_on(seed, rules_dir, gpg_key, env={"PATH": str(only_git)})
    assert found(result, "Z", "no gpg")


def test_merge_zone_a_full_rule_push_of_a_signed_merge_passes_with_the_switch(seed, rules_dir, tmp_path, gpg_key):
    remote = remote_with(seed, tmp_path, seed.second, seed.second)
    tip = signed_commit(seed, gpg_key, committer=GH, zone="+0100")
    result = cli("prepush", seed.path, rules_dir, SEED, "--remote", remote, ON,
                 "--gpg-key", gpg_key["key_file"], "--merge-key-id", gpg_key["fpr"],
                 stdin=push(tip, seed.second))
    assert (result[0], result[1]) == (0, [])


def test_merge_c1_ordinary_commit_committer_0100(seed, rules_dir):
    raw_commit(seed, SEED, [seed.second], False, "fix: x", zone="+0100")
    assert found(seed_on(seed, rules_dir), "Z", "+0100")


def test_merge_c2_ordinary_commit_author_only_0100(seed, rules_dir):
    raw_commit(seed, SEED, [seed.second], False, "fix: x", zone="+0000", author_zone="+0100")
    assert found(seed_on(seed, rules_dir), "Z", "author date")


def test_merge_c3_own_merge_0100(seed, rules_dir):
    hand_merge(seed, SEED)
    assert found(seed_on(seed, rules_dir), "Z", "+0100")


def test_merge_c4_own_merge_0100_with_a_signature(seed, rules_dir):
    hand_merge(seed, SEED, gpgsig=JUNK_PGP)
    assert found(seed_on(seed, rules_dir), "Z", "+0100")


def test_merge_c5_github_merge_unsigned(seed, rules_dir):
    hand_merge(seed, GH)
    assert found(seed_on(seed, rules_dir), "Z", "+0100")


def test_merge_c6_github_merge_junk_pgp_signature(seed, rules_dir):
    hand_merge(seed, GH, gpgsig=JUNK_PGP)
    assert found(seed_on(seed, rules_dir), "Z", "does not verify")


def test_merge_c7_github_merge_non_pgp_signature(seed, rules_dir):
    hand_merge(seed, GH, gpgsig=NOT_PGP)
    assert found(seed_on(seed, rules_dir), "Z", "does not verify")


def test_merge_c8_github_merge_ssh_signature(seed, rules_dir):
    hand_merge(seed, GH, gpgsig=SSH_SIG)
    assert found(seed_on(seed, rules_dir), "Z", "does not verify")


def test_merge_c9_github_merge_other_author(seed, rules_dir):
    web_merge(seed, zone="+0100", author="other <other@example.com>")
    assert found(seed_on(seed, rules_dir), "I", "other <")


def test_merge_c10_github_merge_private_message(seed, rules_dir):
    web_merge(seed, zone="+0100", msg="Merge pull request #3: the plinker")
    assert found(seed_on(seed, rules_dir), "internal", "message")


def test_merge_c11_github_merge_private_tree(seed, rules_dir):
    seed.write("src/notes.txt", "ask the plinker\n")
    seed.second = seed.commit("docs: notes")
    web_merge(seed, zone="+0100")
    assert found(seed_on(seed, rules_dir), "internal", "src/notes.txt")


def test_merge_c12_github_octopus_0100(seed, rules_dir):
    hand_merge(seed, GH, gpgsig=JUNK_PGP, parents=[seed.second, seed.first, seed.first])
    assert found(seed_on(seed, rules_dir), "Z", "+0100")


def test_merge_c13_github_single_parent_signed_0100(seed, rules_dir):
    hand_merge(seed, GH, gpgsig=JUNK_PGP, parents=[seed.second])
    assert found(seed_on(seed, rules_dir), "Z", "+0100")


def test_merge_c14_other_github_address_0100(seed, rules_dir):
    hand_merge(seed, "GitHub <web-flow@github.com>", gpgsig=JUNK_PGP)
    assert found(seed_on(seed, rules_dir), "Z", "+0100")


def test_merge_c15_github_merge_private_signature(seed, rules_dir):
    hand_merge(seed, GH, gpgsig=JUNK_PGP.replace("not a signature", "plinker"))
    assert found(seed_on(seed, rules_dir), "internal", "gpgsig")


def test_merge_c16_github_merge_extra_header(seed, rules_dir):
    hand_merge(seed, GH, gpgsig=JUNK_PGP + "encoding latin1\n")
    assert found(seed_on(seed, rules_dir), "I", "header")


def test_merge_c17_forged_merge_through_prepush(seed, rules_dir):
    tip = hand_merge(seed, GH, gpgsig=NOT_PGP)
    push_lines = f"refs/heads/feat-x {tip} refs/heads/feat-x {seed.second}\n"
    assert found(cli("prepush", seed.path, rules_dir, SEED, "--branches", seed.first, ON, stdin=push_lines),
                 "Z", "+0100")


def j_forgery(seed, n, gpg_key):
    sig = gpgsig_header(gpg_key)
    if n == 1:  # forged GitHub committer + garbage gpgsig, +0100
        return hand_merge(seed, GH, gpgsig=JUNK_PGP)
    if n == 2:  # forged GitHub committer + a real gpgsig replayed onto another commit, +0100
        return hand_merge(seed, GH, gpgsig=sig)
    if n == 3:  # the same at -0800
        return hand_merge(seed, GH, zone="-0800", gpgsig=sig)
    if n == 4:  # own-identity merge +0100 with a SECOND committer header, GitHub's, and a gpgsig
        return hand_merge(seed, f"{SEED} 1795108446 +0100\ncommitter {GH}", gpgsig=sig)
    if n == 5:  # own merge +0100, unsigned
        return hand_merge(seed, SEED)
    if n == 6:  # own merge +0100 with a gpgsig
        return hand_merge(seed, SEED, gpgsig=sig)
    if n == 7:  # GitHub committer, unsigned
        return hand_merge(seed, GH)
    if n == 8:  # gpgsig-sha256 in place of gpgsig
        return hand_merge(seed, GH, gpgsig=sig.replace("gpgsig ", "gpgsig-sha256 ", 1))
    if n == 9:  # 3 parents
        return hand_merge(seed, GH, gpgsig=sig, parents=[seed.second, seed.first, seed.first])
    if n == 10:  # another author
        return hand_merge(seed, GH, gpgsig=sig, author="other <other@example.com>")
    if n == 11:  # a message with a private path
        return hand_merge(seed, GH, gpgsig=sig, msg="Merge pull request #3 from /home/marnox/dev")
    if n == 12:  # a tree blob with a private path
        seed.write("src/notes.txt", "built on /home/marnox/dev\n")
        seed.second = seed.commit("docs: notes")
        return hand_merge(seed, GH, gpgsig=sig)
    # 13: a 1-parent commit with two author headers, +0100 then +0000
    tree = seed.git("rev-parse", "HEAD^{tree}")
    text = (f"tree {tree}\nparent {seed.second}\nauthor {SEED} 1795108446 +0100\nauthor {SEED} 1795108446 +0000\n"
            f"committer {SEED} 1795108446 +0000\n\nfix: x\n")
    sha_ = put_object(seed, text.encode())
    seed.git("update-ref", "refs/heads/main", sha_)
    return sha_


@pytest.mark.parametrize("n", range(1, 14))
def test_merge_j_forgery_fails_with_the_switch(seed, rules_dir, gpg_key, n):
    j_forgery(seed, n, gpg_key)
    code, lines, _ = signed_seed_on(seed, rules_dir, gpg_key)
    assert code == 1 and lines, f"j{n} passes the switch"


def test_merge_j2_a_replayed_signature_does_not_verify(seed, rules_dir, gpg_key):
    j_forgery(seed, 2, gpg_key)
    assert found(signed_seed_on(seed, rules_dir, gpg_key), "Z", "BADSIG")


def test_merge_j4_a_second_committer_header_is_a_finding(seed, rules_dir, gpg_key):
    j_forgery(seed, 4, gpg_key)
    assert found(signed_seed_on(seed, rules_dir, gpg_key), "I", "committer written 2 times")


def test_merge_j13_a_second_author_header_is_a_finding_without_the_switch(seed, rules_dir, gpg_key):
    j_forgery(seed, 13, gpg_key)
    assert found(cli("seed", seed.path, rules_dir, SEED), "I", "author written 2 times")
    assert found(cli("seed", seed.path, rules_dir, SEED), "Z", "author date")


def test_merge_twin_one_author_and_one_committer_header_pass(seed, rules_dir):
    tree = seed.git("rev-parse", "HEAD^{tree}")
    sha_ = put_object(seed, (f"tree {tree}\nparent {seed.second}\nauthor {SEED} 1795108446 +0000\n"
                             f"committer {SEED} 1795108446 +0000\n\nfix: x\n").encode())
    seed.git("update-ref", "refs/heads/main", sha_)
    assert cli("seed", seed.path, rules_dir, SEED)[0] == 0
    assert seed_on(seed, rules_dir)[0] == 0

def test_github_signed_ignores_a_long_tmpdir(tmp_path, monkeypatch, gpg_key):
    long_tmp = tmp_path / ("long-" + "x" * 100)
    long_tmp.mkdir()
    monkeypatch.setenv("TMPDIR", str(long_tmp))
    headers = (f"tree {'1' * 40}\nparent {'2' * 40}\nparent {'3' * 40}\n"
               f"author {SEED} 1795108446 +0100\ncommitter {GH} 1795108446 +0100\n")
    msg = "Merge pull request #3 from acme/x\n"
    data = (headers + gpgsig_header(gpg_key, (headers + "\n" + msg).encode()) + "\n" + msg).encode()
    assert leakscan.github_signed(data, key_file=gpg_key["key_file"], key_id=gpg_key["fpr"]) == ""
