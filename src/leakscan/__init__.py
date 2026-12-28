"""leakscan: zero-dependency scanner for public-repository leaks and signed allowlists."""

from .decode import (
    blob_key,
    decoded,
    scan_blob,
    tree_paths,
)
from .rules import (
    BASE64_RUN,
    CONTRACT_PATH,
    CONTRACT_PREFIXES,
    DIGEST,
    EXACT_ROW,
    GITLINK,
    PERCENT,
    Rules,
    contract_pattern,
    normalize_prefixes,
)
from .scanner import (
    GITHUB_KEY_FILE,
    GITHUB_MERGE_KEY,
    GITHUB_MERGER,
    check_commit,
    git,
    github_signed,
    parse_commit,
    remote_main,
    scan_objects,
    scan_tree,
    split_signature,
)

__version__ = "0.1.0"

__all__ = [
    "BASE64_RUN",
    "CONTRACT_PATH",
    "CONTRACT_PREFIXES",
    "DIGEST",
    "EXACT_ROW",
    "GITLINK",
    "GITHUB_KEY_FILE",
    "GITHUB_MERGE_KEY",
    "GITHUB_MERGER",
    "PERCENT",
    "Rules",
    "__version__",
    "blob_key",
    "check_commit",
    "contract_pattern",
    "decoded",
    "git",
    "github_signed",
    "normalize_prefixes",
    "parse_commit",
    "remote_main",
    "scan_blob",
    "scan_objects",
    "scan_tree",
    "split_signature",
    "tree_paths",
]
