"""Shared constants, path policies, secret patterns, and core types."""

from __future__ import annotations

import re
from dataclasses import dataclass

DEFAULT_MAX_RAW_FILES = 5000
DEFAULT_MAX_STAGED_FILES = 5000
DEFAULT_MAX_ZIP_ENTRIES = 10000
DEFAULT_MAX_RAW_BYTES = 1073741824  # 1 GiB
DEFAULT_MAX_SINGLE_BYTES = 95 * 1024 * 1024  # 95 MiB
DEFAULT_MAX_UNZIP_TOTAL = 500 * 1024 * 1024  # 500 MiB
DEFAULT_SCAN_TIMEOUT_SEC = 120.0
MAX_CONTAINER_DEPTH = 3
MAX_EMBEDDED_GZ_PROBES = 64
MAX_TAR_METADATA_BYTES = 256 * 1024
MAX_TAR_PAX_RECORDS = 1024
MAX_TAR_TOTAL_PAX_RECORDS = 4096
MAX_TAR_TOTAL_METADATA_BYTES = 2 * 1024 * 1024
MAX_GZIP_HEADER_BYTES = 64 * 1024
MAX_LZMA_MEMLIMIT = 64 * 1024 * 1024
STREAM_CHUNK = 64 * 1024  # 64 KiB streaming read/write/hash chunk
CHUNK_BYTES = 1024 * 1024  # 1 MiB chunked secret scan window (divisible by 4 for UTF-32)
CHUNK_OVERLAP = 8192  # covers long OIDC/GCP JWTs across 1 MiB boundaries
BIN_CHUNK_OVERLAP = 32768  # byte overlap covers UTF-32 long JWTs across 1 MiB boundaries
MAGIC_CHUNK_OVERLAP = 16

ASCII_PRINTABLE_RUN_RE = re.compile(rb"[\x20-\x7e\t\r\n]{8,}")
UTF16LE_PRINTABLE_RUN_RE = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00){8,}")
UTF16LE_TAIL_RUN_RE = re.compile(rb"\x00(?:[\x20-\x7e\t\r\n]\x00){7,}")
UTF16BE_PRINTABLE_RUN_RE = re.compile(rb"(?:\x00[\x20-\x7e\t\r\n]){8,}")
UTF32LE_PRINTABLE_RUN_RE = re.compile(rb"(?:[\x20-\x7e\t\r\n]\x00\x00\x00){8,}")
UTF32LE_TAIL_RUN_RE = re.compile(rb"\x00\x00\x00(?:[\x20-\x7e\t\r\n]\x00\x00\x00){7,}")
UTF32BE_PRINTABLE_RUN_RE = re.compile(rb"(?:\x00\x00\x00[\x20-\x7e\t\r\n]){8,}")
STRIDE2_NUL8 = b"\x00" * 8
PRINTABLE_ASCII_BYTES = frozenset(range(0x20, 0x7F)) | frozenset({9, 10, 13})
ZERO_WIDTH_RE = re.compile(r"[\u200b-\u200d\u2060\ufeff]")
JSON_UNICODE_ESCAPE_RE = re.compile(r"\\u([0-9a-fA-F]{4})")
BIDI_CONTROL_CHARS = frozenset("\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")

_ZW_CHARS = ("\u200b", "\u200c", "\u200d", "\u2060", "\ufeff")
# Order UTF-32 before UTF-16 so stripping 4-byte sequences never leaves stray NUL pairs.
ZERO_WIDTH_BYTE_SEQS: tuple[bytes, ...] = (
    *(c.encode("utf-32-le") for c in _ZW_CHARS),
    *(c.encode("utf-32-be") for c in _ZW_CHARS),
    *(c.encode("utf-16-le") for c in _ZW_CHARS),
    *(c.encode("utf-16-be") for c in _ZW_CHARS),
    *(c.encode("utf-8") for c in _ZW_CHARS),
)
ZERO_WIDTH_BYTES_RE = re.compile(b"|".join(re.escape(s) for s in ZERO_WIDTH_BYTE_SEQS))
ZW_UTF8_GUARDS: tuple[bytes, ...] = (b"\xe2\x80", b"\xe2\x81", b"\xef\xbb")
ZW_UTF16_GUARDS: tuple[bytes, ...] = (
    b"\x0b\x20", b"\x0c\x20", b"\x0d\x20", b"\x60\x20", b"\xff\xfe",
    b"\x20\x0b", b"\x20\x0c", b"\x20\x0d", b"\x20\x60", b"\xfe\xff",
)

ZIP_MAGICS: tuple[bytes, ...] = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
OFFICE_ZIP_EXTS = frozenset({".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".epub"})
TAR_SUFFIXES: tuple[str, ...] = (".tar", ".tgz", ".tar.gz", ".tbz2", ".tar.bz2", ".txz", ".tar.xz")
GZIP_MAGIC = b"\x1f\x8b"
BZIP2_MAGIC_PREFIX = b"BZh"
BZIP2_BLOCK_MAGIC = b"\x31\x41\x59\x26\x53\x59"
XZ_MAGIC = b"\xfd7zXZ\x00"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"
ZSTD_SUFFIXES: tuple[str, ...] = (".zst", ".zstd", ".tar.zst")
SEVENZ_MAGIC = b"7z\xbc\xaf\x27\x1c"
RAR_MAGIC = b"Rar!\x1a\x07"
RAR_MAGICS: tuple[bytes, ...] = (b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")

# Permanently blocked IDE, VCS, hook, CI, and environment execution paths (cannot be overridden).
PERMANENT_PROTECTED_NAMES = frozenset({
    ".git",
    ".github",
    ".gitea",
    ".forgejo",
    ".buildkite",
    ".vscode",
    ".devcontainer",
    ".idea",
    ".husky",
    ".githooks",
    ".gitmodules",
    ".gitattributes",
    ".gitignore",
    ".envrc",
    ".direnv",
    ".gitconfig",
    ".lldbinit",
    ".pre-commit-config.yaml",
    ".gitlab-ci.yml",
    "jenkinsfile",
    ".circleci",
    ".zed",
    ".gdrive-sync-ignore",
})

# AI agent instruction & MCP config directories/filenames blocked by default to prevent
# indirect prompt-injection "rules file backdoor" commits unless explicitly opted in.
AGENT_CONFIG_DIRS = frozenset({
    ".cursor",
    ".claude",
    ".gemini",
    ".windsurf",
    ".cline",
    ".roo",
    ".codex",
    ".continue",
    ".junie",
    ".kiro",
    ".amazonq",
    ".opencode",
    ".agent",
    ".agents",
    ".trae",
})

AGENT_CONFIG_FILES = frozenset({
    ".mcp.json",
    "mcp.json",
    "claude.md",
    "claude.local.md",
    "agents.md",
    "agents.override.md",
    "gemini.md",
    ".cursorrules",
    ".windsurfrules",
    ".clinerules",
    ".roorules",
    ".muserules",
    ".goosehints",
    ".aider.conf.yml",
    ".aider.conf.yaml",
    "opencode.json",
    "opencode.jsonc",
})

# Build execution surface files blocked by default; opt in via allow_build_config_files=true.
BUILD_CONFIG_FILES = frozenset({
    "makefile",
    "gnumakefile",
    "setup.py",
    "pyproject.toml",
    "build.rs",
    ".yarnrc.yml",
    "justfile",
    "taskfile.yml",
    "taskfile.yaml",
})

WINDOWS_RESERVED_NAMES = frozenset({
    "CON",
    "PRN",
    "AUX",
    "NUL",
    "CONIN$",
    "CONOUT$",
    "CLOCK$",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
    "COM\u00b9",
    "COM\u00b2",
    "COM\u00b3",
    "LPT\u00b9",
    "LPT\u00b2",
    "LPT\u00b3",
})
WINDOWS_FORBIDDEN_CHARS = frozenset('<>:"|?*\\')

SENSITIVE_REGEXES: tuple[re.Pattern[str], ...] = (
    re.compile(r"^\.env$", re.I),
    re.compile(r"^\.env\.(?!(?:example|sample|template)$).+$", re.I),
    re.compile(r"^auth\.json$", re.I),
    re.compile(r"^rclone\.conf$", re.I),
    re.compile(r"^\.git-credentials$", re.I),
    re.compile(r"^_netrc$", re.I),
    re.compile(r"^terraform\.tfstate(?:\..+)?$", re.I),
    re.compile(r"\.tfvars$", re.I),
    re.compile(r"\.pem$", re.I),
    re.compile(r"\.key$", re.I),
    re.compile(r"\.p8$", re.I),
    re.compile(r"\.ppk$", re.I),
    re.compile(r"\.ovpn$", re.I),
    re.compile(r"^id_rsa", re.I),
    re.compile(r"^id_ed25519", re.I),
    re.compile(r"^id_ecdsa", re.I),
    re.compile(r"^id_dsa", re.I),
    re.compile(r"\.pfx$", re.I),
    re.compile(r"\.p12$", re.I),
    re.compile(r"\.jks$", re.I),
    re.compile(r"\.keystore$", re.I),
    re.compile(r"\.kdbx$", re.I),
    re.compile(r"^\.npmrc$", re.I),
    re.compile(r"^\.pypirc$", re.I),
    re.compile(r"^\.netrc$", re.I),
    re.compile(r"^\.htpasswd$", re.I),
    re.compile(r"^kubeconfig", re.I),
    re.compile(r"^client_secret.*\.json$", re.I),
    re.compile(r"^service[-_]?account.*\.json$", re.I),
    re.compile(r"(?:^|[-_.])sa[-_]?key.*\.json$", re.I),
    re.compile(
        r"^(?:credentials|secrets?|tokens?)\.(?:json|ya?ml|toml|ini|txt|env|xml|cfg)$",
        re.I,
    ),
)

SENSITIVE_PATH_REGEXES: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?:^|/)\.aws/credentials$", re.I),
    re.compile(r"(?:^|/)\.aws/config$", re.I),
    re.compile(r"(?:^|/)\.docker/config\.json$", re.I),
    re.compile(r"(?:^|/)\.kube/config$", re.I),
    re.compile(r"(?:^|/)application_default_credentials\.json$", re.I),
    re.compile(r"(?:^|/)\.ssh/config$", re.I),
    re.compile(r"(?:^|/)\.ssh/authorized_keys$", re.I),
    re.compile(r"(?:^|/)gcloud/credentials\.db$", re.I),
    re.compile(r"(?:^|/)\.gnupg(?:/|$)", re.I),
    re.compile(r"(?:^|/)secring\.gpg$", re.I),
    re.compile(r"(?:^|/)private-keys-v1\.d(?:/|$)", re.I),
    re.compile(r"(?:^|/)\.azure/(?:accessTokens|azureProfile)\.json$", re.I),
    re.compile(r"(?:^|/)\.composer/auth\.json$", re.I),
    re.compile(r"(?:^|/)\.m2/settings\.xml$", re.I),
)

# High-distinctiveness prefix tokens drop leading \b so glued strings (e.g.
# "wordghp_...", "XBearer <tok>", "xpostgres://<user>:<pass>@h", "ELFghp_...") are caught.
SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "GITHUB_TOKEN",
        re.compile(r"(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})"),
    ),
    ("GOOGLE_API_KEY", re.compile(r"AIza[0-9A-Za-z_-]{20,}")),
    ("GOOGLE_OAUTH_CLIENT_SECRET", re.compile(r"GOCSPX-[A-Za-z0-9_-]{20,}")),
    ("GOOGLE_OAUTH_ACCESS_TOKEN", re.compile(r"ya29\.[0-9A-Za-z_-]{20,}")),
    ("API_KEY_SK", re.compile(r"sk-[A-Za-z0-9_-]{20,}")),
    ("AWS_ACCESS_KEY", re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("PRIVATE_KEY", re.compile(r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY(?: BLOCK)?-----")),
    (
        "GCP_SA_JSON",
        re.compile(
            r'"type"\s*:\s*"service_account"[\s\S]{0,4096}"private_key"\s*:\s*"-----BEGIN'
        ),
    ),
    (
        "JWT",
        re.compile(r"\b(?:ey|ew)[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    ("BEARER_TOKEN", re.compile(r"Bearer\s+[A-Za-z0-9\-._~+/]{20,}=*")),
    (
        "DB_URL_PASSWORD",
        re.compile(
            r"(?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|mssql|sqlserver|amqp|amqps|oracle|jdbc:[a-z]+)://[^:\s/]+:[^@\s<>{}]{4,}@"
        ),
    ),
    ("STRIPE_KEY", re.compile(r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}")),
    (
        "SLACK_TOKEN",
        re.compile(r"(?:xox[baprs]-[A-Za-z0-9-]{20,}|xapp-[0-9]+-[A-Za-z0-9-]{20,})"),
    ),
    (
        "SLACK_WEBHOOK",
        re.compile(r"https://hooks\.slack\.com/services/T[A-Z0-9]{8,}/B[A-Z0-9]{8,}/[A-Za-z0-9]{20,}"),
    ),
    ("GITLAB_TOKEN", re.compile(r"glpat-[A-Za-z0-9_-]{20,}")),
    ("HUGGINGFACE_TOKEN", re.compile(r"hf_[A-Za-z0-9]{20,}")),
    ("NPM_TOKEN", re.compile(r"npm_[A-Za-z0-9]{20,}")),
    ("PYPI_TOKEN", re.compile(r"pypi-AgEI[A-Za-z0-9_-]{40,}")),
    ("SENDGRID_API_KEY", re.compile(r"SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{24,}")),
    ("TELEGRAM_BOT_TOKEN", re.compile(r"\b[0-9]{8,10}:AA[A-Za-z0-9_-]{33}\b")),
    ("AGE_SECRET_KEY", re.compile(r"AGE-SECRET-KEY-1[QPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{58}")),
    ("HASHICORP_VAULT_TOKEN", re.compile(r"hv[sb]\.[A-Za-z0-9_-]{24,}")),
    ("SHOPIFY_TOKEN", re.compile(r"shp(?:at|pa|ss|ca)_[a-fA-F0-9]{32}")),
    ("DIGITALOCEAN_TOKEN", re.compile(r"do[por]_v1_[a-f0-9]{64}")),
    ("LINEAR_API_KEY", re.compile(r"lin_api_[A-Za-z0-9]{40}")),
    ("SUPABASE_TOKEN", re.compile(r"sbp_[a-f0-9]{40}")),
    ("CLOUDFLARE_ORIGIN_CA", re.compile(r"v1\.0-[a-f0-9]{24}-[a-f0-9]{146}")),
    (
        "TWILIO_API_KEY",
        re.compile(r"(?i:twilio[a-z0-9_.\-\s]{0,24}[:=]\s*[\"']?)SK[0-9a-f]{32}"),
    ),
    ("AZURE_STORAGE_KEY", re.compile(r"AccountKey=[A-Za-z0-9+/=]{60,120}")),
    ("URL_BASIC_AUTH", re.compile(r"https?://([^/\s:@]+):([^/\s@]{8,})@([^/\s:]+)")),
)

BINARY_SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(rx.pattern[2:], rx.flags))
    if (name == "JWT" and rx.pattern.startswith(r"\b"))
    else (name, rx)
    for name, rx in SECRET_RULES
)

# Exact per-rule lowercase literal anchors (every match of a rule MUST contain at least one anchor).
RULE_ANCHORS_LOW: dict[str, tuple[str, ...]] = {
    "GITHUB_TOKEN": ("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
    "GOOGLE_API_KEY": ("aiza",),
    "GOOGLE_OAUTH_CLIENT_SECRET": ("gocspx-",),
    "GOOGLE_OAUTH_ACCESS_TOKEN": ("ya29.",),
    "API_KEY_SK": ("sk-",),
    "AWS_ACCESS_KEY": ("akia", "asia"),
    "PRIVATE_KEY": ("private key",),
    "GCP_SA_JSON": ("service_account",),
    "JWT": ("ey", "ew"),
    "BEARER_TOKEN": ("bearer",),
    "DB_URL_PASSWORD": ("://",),
    "STRIPE_KEY": ("sk_live_", "sk_test_", "rk_live_", "rk_test_"),
    "SLACK_TOKEN": ("xoxb-", "xoxa-", "xoxp-", "xoxr-", "xoxs-", "xapp-"),
    "SLACK_WEBHOOK": ("hooks.slack.com",),
    "GITLAB_TOKEN": ("glpat-",),
    "HUGGINGFACE_TOKEN": ("hf_",),
    "NPM_TOKEN": ("npm_",),
    "PYPI_TOKEN": ("pypi-agei",),
    "SENDGRID_API_KEY": ("sg.",),
    "TELEGRAM_BOT_TOKEN": (":aa",),
    "AGE_SECRET_KEY": ("age-secret-key-1",),
    "HASHICORP_VAULT_TOKEN": ("hvs.", "hvb."),
    "SHOPIFY_TOKEN": ("shpat_", "shppa_", "shpss_", "shpca_"),
    "DIGITALOCEAN_TOKEN": ("dop_v1_", "doo_v1_", "dor_v1_"),
    "LINEAR_API_KEY": ("lin_api_",),
    "SUPABASE_TOKEN": ("sbp_",),
    "CLOUDFLARE_ORIGIN_CA": ("v1.0-",),
    "TWILIO_API_KEY": ("twilio",),
    "AZURE_STORAGE_KEY": ("accountkey=",),
    "URL_BASIC_AUTH": ("://",),
}
GENERIC_ANCHORS_LOW: tuple[str, ...] = (
    "password", "passwd", "pwd", "credential", "api_key", "api-key", "apikey",
    "client_secret", "client-secret", "access_token", "access-token",
    "secret_key", "secret-key", "aws_secret", "aws-secret", "auth_token",
    "auth-token", "private_token", "private-token", "token",
)

# Fast literal anchors to avoid running expensive regexes on clean chunks.
# Bare "ey"/"ew" are checked separately in scan_text_for_hits() with a "." gate.
SCAN_LITERAL_ANCHORS: tuple[str, ...] = (
    "ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_", "AIza", "GOCSPX-",
    "ya29.", "sk-", "sk_live_", "sk_test_", "rk_live_", "rk_test_", "AKIA",
    "ASIA", "PRIVATE KEY", "service_account", "Bearer", "://", "xoxb-", "xoxa-",
    "xoxp-", "xoxr-", "xoxs-", "xapp-", "hooks.slack.com", "glpat-", "hf_",
    "npm_", "pypi-AgEI", "SG.", ":AA", "AGE-SECRET-KEY-1", "hvs.", "hvb.",
    "shpat_", "shppa_", "shpss_", "shpca_", "dop_v1_", "doo_v1_", "dor_v1_",
    "lin_api_", "sbp_", "v1.0-", "twilio", "AccountKey=", *GENERIC_ANCHORS_LOW,
)
SCAN_LITERAL_ANCHORS_LOW: tuple[str, ...] = tuple(a.lower() for a in SCAN_LITERAL_ANCHORS)

JWT_EY_RE = re.compile(r"ey[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
JWT_EW_RE = re.compile(r"ew[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}")
# Strip optional leading quote (unused by group(1)) so Python's regex engine skips quickly;
# pre-check with GENERIC_KEY_SEP_RE avoids scanning chunks that only contain bare keywords like "pwd".
GENERIC_KEY_SEP_RE = re.compile(
    r"""(?i)(?:password|passwd|pwd|credential|api[-_]?key|client[-_]?secret|access[-_]?token|secret[-_]?key|aws[-_]?secret[-_]?access[-_]?key|auth[-_]?token|private[-_]?token|token)["']?\s*[:=]"""
)
GENERIC_ASSIGNMENT_RE = re.compile(
    r"""(?i)(?:password|passwd|pwd|credential|api[-_]?key|client[-_]?secret|access[-_]?token|secret[-_]?key|aws[-_]?secret[-_]?access[-_]?key|auth[-_]?token|private[-_]?token|token)["']?\s*[:=]\s*["']?([^\s"'`,;)}\]]{16,})"""
)
PLACEHOLDER_SUBSTRINGS: tuple[str, ...] = (
    "your_", "example", "placeholder", "dummy", "changeme", "replace_me",
    "xxxx", "****", "test_", "synthetic_", "redact", "sample",
)
PLACEHOLDER_MARKER_WORDS = frozenset({
    "your", "example", "placeholder", "dummy", "changeme", "replace",
    "synthetic", "redact", "redacted", "sample", "fake", "mock", "stub",
    "todo", "tbd", "xxx", "xxxx",
})
PLACEHOLDER_ALLOWED_WORDS = PLACEHOLDER_MARKER_WORDS | frozenset({
    "me", "with", "here", "please", "real", "new", "my", "the", "strong", "test",
    "key", "api", "token", "secret", "password", "passwd", "pwd", "pass",
    "client", "access", "auth", "private", "credential", "credentials",
    "value", "val", "string", "str", "foo", "bar", "baz",
})
REPEATED_MASK_RE = re.compile(r"^[xX*._\-0]+$")

BINARY_MAGICS: tuple[bytes, ...] = (
    b"\x89PNG\r\n\x1a\n",
    b"PK\x03\x04",
    b"PK\x05\x06",
    b"PK\x07\x08",
    b"7z\xbc\xaf\x27\x1c",
    b"Rar!\x1a\x07",
    b"\x7fELF",
    b"\x00asm",
    b"SQLite format 3\x00",
)

ERROR_CODE_PRIORITY: tuple[str, ...] = (
    "SECRET_DETECTED",
    "PROTECTED_PATH_BLOCKED",
    "AGENT_CONFIG_BLOCKED",
    "BUILD_CONFIG_BLOCKED",
    "DISGUISED_ARCHIVE",
    "UNSUPPORTED_ARCHIVE",
    "WINDOWS_UNSAFE_FILENAME",
    "CASE_COLLISION",
    "PATH_COLLISION",
    "SIZE_CEILING_EXCEEDED",
    "SCAN_TIMEOUT",
)

@dataclass
class GuardrailResult:
    staged_count: int
    staged_bytes: int
    unzipped_count: int
    skipped_nested_count: int
    elapsed_seconds: float

class GuardrailError(RuntimeError):
    """Raised when a hard security, size, collision, or integrity guardrail blocks sync."""

    def __init__(self, message: str, error_code: str = "GUARDRAIL_BLOCKED") -> None:
        super().__init__(message)
        self.error_code = error_code
