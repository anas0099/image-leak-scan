"""Path classification and secret detection.

Every function here takes an absolute, normalized path inside the image
(``/app/fix.patch``) and, for content checks, the bytes of a small file.
Secret values never leave this module: callers only get the kind of secret.
"""

from __future__ import annotations

import posixpath
import re

# Directories whose files come from the distribution, language package managers or
# caches. Answers, tests and secrets put there by a task author are rare, and the
# same directories are full of files named like tests, patches and example keys.
_SYSTEM_PREFIXES = (
    "/bin/",
    "/boot/",
    "/dev/",
    "/lib/",
    "/lib32/",
    "/lib64/",
    "/libx32/",
    "/proc/",
    "/run/",
    "/sbin/",
    "/sys/",
    "/usr/",
    "/var/cache/",
    "/var/lib/",
    "/etc/alternatives/",
    "/etc/ssl/",
    "/opt/conda/pkgs/",
)
# Exceptions inside the prefixes above: common working directories and scripts.
_NOT_SYSTEM_PREFIXES = ("/usr/src/", "/usr/local/src/", "/usr/local/bin/")
_SYSTEM_SEGMENTS = (
    "/site-packages/",
    "/dist-packages/",
    "/node_modules/",
    "/.cache/",
    "/.npm/",
    "/.cargo/registry/",
    "/.cargo/git/",
    "/.rustup/",
    "/go/pkg/mod/",
    "/.m2/repository/",
    "/.gradle/caches/",
    "/.conda/pkgs/",
)


def is_system_path(path: str) -> bool:
    """True for files that belong to the OS, a package manager or a cache."""
    if path.startswith(_NOT_SYSTEM_PREFIXES):
        return False
    if path.startswith(_SYSTEM_PREFIXES):
        return True
    return any(segment in path for segment in _SYSTEM_SEGMENTS)


def git_dir_of(path: str) -> str | None:
    """The ``.../.git`` directory that contains ``path`` (or is ``path``), if any."""
    if path.endswith("/.git"):
        return path
    index = path.find("/.git/")
    if index < 0:
        return None
    return path[: index + len("/.git")]


# --- Answer-like names --------------------------------------------------------

_PATCH_SUFFIXES = (".patch", ".diff")
_ANSWER_STEMS = re.compile(
    r"^(?:solution|solutions|solve|solver_solution|answer|answers|answer_key|"
    r"expected_outputs?|expected_results?|expected_answers?|golden_outputs?|"
    r"ground_truth|groundtruth|reference_solution|ref_solution|oracle|gold_patch)$"
)
_ANSWER_DIRS = frozenset(
    {"solution", "solutions", "oracle", "answers", "answer_key", "expected_output",
     "expected_outputs", "ground_truth", "reference_solution"}
)  # fmt: skip


def _stem(name: str) -> str:
    stem = name.lower()
    while True:
        base, dot, _ = stem.rpartition(".")
        if not dot or not base:
            return stem
        stem = base


def answer_name_reason(path: str) -> str | None:
    """Why a file name looks like an answer artifact, or None."""
    name = posixpath.basename(path)
    lower = name.lower()
    if lower.endswith(_PATCH_SUFFIXES):
        return "patch file"
    if _ANSWER_STEMS.match(_stem(name).replace("-", "_")):
        return "answer-like name"
    return None


def answer_dir_of(path: str) -> str | None:
    """The outermost directory named like an answer folder that holds ``path``."""
    parts = path.split("/")
    for i, part in enumerate(parts[1:-1], start=1):
        if part.lower().replace("-", "_") in _ANSWER_DIRS:
            return "/".join(parts[: i + 1])
    return None


# --- Test files -----------------------------------------------------------------

_TEST_FILE = re.compile(
    r"^(?:test_.+\.py|.+_test\.py|tests?\.py|conftest\.py|test\.sh|run[-_]tests?\.sh|"
    r".+_test\.go|.+\.(?:test|spec)\.(?:js|jsx|ts|tsx|mjs|cjs))$"
)
_TEST_DIRS = frozenset({"tests", "test", "__tests__"})


def is_test_path(path: str) -> bool:
    """True for test files and files inside a tests/ directory."""
    parts = path.split("/")
    if _TEST_FILE.match(parts[-1]):
        return True
    return any(part in _TEST_DIRS for part in parts[1:-1])


# --- Secrets --------------------------------------------------------------------

CONTENT_LIMIT = 1 << 20  # scan files up to 1 MiB
_SNIFF = 8192

_TOKEN_PATTERNS: tuple[tuple[str, re.Pattern[bytes]], ...] = (
    ("private key", re.compile(rb"-----BEGIN (?:RSA |DSA |EC |OPENSSH |ENCRYPTED |PGP )?"
                               rb"PRIVATE KEY(?: BLOCK)?-----")),
    ("GitHub token", re.compile(rb"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b")),
    ("GitHub token", re.compile(rb"\bgithub_pat_[A-Za-z0-9_]{60,}")),
    ("AWS access key ID", re.compile(rb"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("API key (sk-...)", re.compile(rb"\bsk-[A-Za-z0-9][A-Za-z0-9_-]{30,}")),
    ("Stripe live key", re.compile(rb"\b(?:sk|rk)_live_[0-9A-Za-z]{20,}")),
    ("Slack token", re.compile(rb"\bxox[abposr]-[A-Za-z0-9-]{10,}")),
    ("Hugging Face token", re.compile(rb"\bhf_[A-Za-z0-9]{34,}\b")),
    ("Google API key", re.compile(rb"\bAIza[0-9A-Za-z_-]{35}\b")),
)  # fmt: skip
_HAS_DIGIT = re.compile(rb"[0-9]")
_HAS_LETTER = re.compile(rb"[A-Za-z]")

_KEY_FILES = frozenset(
    {"id_rsa", "id_dsa", "id_ecdsa", "id_ed25519", "id_ecdsa_sk", "id_ed25519_sk"}
)
_ENV_SAMPLES = (".example", ".sample", ".template", ".dist", ".defaults")
_ENV_SECRET = re.compile(
    rb"^\s*(?:export\s+)?[A-Za-z0-9_]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?|AUTH)"
    rb"[A-Za-z0-9_]*\s*=\s*['\"]?[^\s'\"#]",
    re.IGNORECASE | re.MULTILINE,
)
_PASSWORD = re.compile(rb"\bpassword\b", re.IGNORECASE)
_DOCKER_AUTH = re.compile(rb'"(?:auth|identitytoken)"\s*:\s*"[^"]+"')
_NPM_AUTH = re.compile(rb"_(?:authToken|auth|password)\s*=\s*\S", re.IGNORECASE)
_AWS_KEYS = re.compile(rb"aws_(?:secret_access_key|access_key_id|session_token)\s*=\s*\S")

# Assignments and URLs that carry a credential whatever its format.
_SECRET_ASSIGNMENT = re.compile(
    r"([A-Za-z0-9_-]*(?:KEY|TOKEN|SECRET|PASSWORD|PASSWD|CREDENTIALS?)[A-Za-z0-9_-]*\s*=\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s;&|]+)",
    re.IGNORECASE,
)
_URL_PASSWORD = re.compile(r"(://[^\s/:@]*:)[^\s/@]+@")
_URL_USER = re.compile(r"(://)[^\s/:@]+@")
REDACTED = "***"

# Kinds of secret that are likely configuration rather than a live credential.
WEAK_KINDS = frozenset({"dotenv file with credential-like variables"})


def wants_content(path: str, size: int) -> bool:
    """Whether the reader should keep this file's bytes for :func:`secret_kinds`."""
    return size <= CONTENT_LIMIT and not is_system_path(path)


def _file_kind(path: str, data: bytes) -> str | None:
    name = posixpath.basename(path)
    lower = name.lower()
    if lower in _KEY_FILES:
        return "SSH private key file" if data.strip() else None
    if path.endswith("/.aws/credentials"):
        return "AWS credentials file" if _AWS_KEYS.search(data) else None
    if lower in (".netrc", "_netrc"):
        return "netrc file with a password" if _PASSWORD.search(data) else None
    if lower == ".pypirc":
        return ".pypirc with a password" if _PASSWORD.search(data) else None
    if lower == ".git-credentials":
        return "git credentials file" if data.strip() else None
    if lower == ".npmrc":
        return ".npmrc with an auth token" if _NPM_AUTH.search(data) else None
    if path.endswith("/.docker/config.json"):
        return "Docker registry credentials" if _DOCKER_AUTH.search(data) else None
    if path.endswith("/.config/gh/hosts.yml"):
        return "GitHub CLI token file" if b"oauth_token" in data else None
    if (lower == ".env" or lower.startswith(".env.")) and not lower.endswith(_ENV_SAMPLES):
        return "dotenv file with credential-like variables" if _ENV_SECRET.search(data) else None
    return None


def _token_kinds(data: bytes) -> list[str]:
    kinds: list[str] = []
    for kind, pattern in _TOKEN_PATTERNS:
        if kind in kinds:
            continue
        for match in pattern.finditer(data):
            value = match.group(0)
            if b"EXAMPLE" in value.upper():
                continue  # documented placeholders such as AKIAIOSFODNN7EXAMPLE
            if kind == "API key (sk-...)" and not (
                _HAS_DIGIT.search(value[3:]) and _HAS_LETTER.search(value[3:])
            ):
                continue
            kinds.append(kind)
            break
    return kinds


def secret_kinds(path: str, data: bytes) -> tuple[str, ...]:
    """Kinds of credential found in a file, by name and by token format.

    Binary files (a NUL byte in the first 8 KiB) are only checked by name.
    """
    kinds: list[str] = []
    file_kind = _file_kind(path, data)
    if file_kind:
        kinds.append(file_kind)
    if b"\0" not in data[:_SNIFF]:
        kinds.extend(kind for kind in _token_kinds(data) if kind not in kinds)
    return tuple(kinds)


def redact(text: str) -> str:
    """``text`` with tokens, credential-like assignments and URL logins replaced by ``***``."""
    data = text.encode("utf-8", "surrogatepass")
    for _, pattern in _TOKEN_PATTERNS:
        data = pattern.sub(REDACTED.encode(), data)
    text = data.decode("utf-8", "surrogatepass")
    text = _SECRET_ASSIGNMENT.sub(rf"\1{REDACTED}", text)
    text = _URL_PASSWORD.sub(rf"\1{REDACTED}@", text)
    return _URL_USER.sub(rf"\1{REDACTED}@", text)
