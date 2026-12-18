"""Protocol constants from SPEC.md 1.0.0.

These values are protocol / safety constants, not policy budgets.  Policy
budgets live in ``oracle.config.yaml`` and are clamped by the JSON Schema.
"""

from __future__ import annotations

# SPEC.md §1.4.1 Step 4 -- extend-only recursive locked-path floor.
FRAMEWORK_MANDATORY_LOCKED_PATHS: tuple[str, ...] = (
    "**/.gitattributes",
    "**/.gitmodules",
    "**/Dockerfile*",
    "**/Containerfile*",
    "**/docker-compose*",
    "**/compose*.y*ml",
    "**/.dockerignore",
    ".github/**",
    "oracle.config.yaml",
    "SPEC.md",
    "REVIEW.md",
    "pytest.ini",
    "vitest.config.*",
    "jest.config.*",
)

# SPEC.md §4.2.1 -- the ONLY paths a ``change_type: bootstrap`` contract may unlock.
BOOTSTRAP_UNLOCKABLE_PATTERNS: tuple[str, ...] = (
    "**/Dockerfile*",
    "**/Containerfile*",
    "**/docker-compose*",
    "**/compose*.y*ml",
    "**/.dockerignore",
)

# SPEC.md §1.4.1 Step 4 & §4.2.1 -- mandatory floor paths NEVER unlocked even by bootstrap.
BOOTSTRAP_NEVER_UNLOCKABLE_PATTERNS: tuple[str, ...] = (
    "**/.gitattributes",
    "**/.gitmodules",
    ".github/**",
    "oracle.config.yaml",
    "SPEC.md",
    "REVIEW.md",
    "pytest.ini",
    "vitest.config.*",
    "jest.config.*",
)

# SPEC.md §0.4 -- defaults.  Ranges are enforced by oracle.config.schema.json.
DEFAULT_BUDGETS: dict = {
    "max_acceptance_criteria": 5,
    "max_contract_rows_per_examiner": 12,
    "max_public_smoke_examples": 2,
    "max_free_regrades_per_task": 3,
    "max_audit_remediation_rounds": 1,
    "max_sut_build_seconds": 600,
    "max_grade_seconds": 300,
    "max_case_timeout_seconds": 30,
    "sanitizer_max_slug_chars": 96,
    "by_lane": {
        "standard": {
            "max_grading_retries_per_task": 3,
            "property_samples_regression": 32,
            "property_samples_ephemeral": 32,
        },
        "high-risk": {
            "max_grading_retries_per_task": 2,
            "property_samples_regression": 64,
            "property_samples_ephemeral": 64,
        },
    },
}

# SPEC.md §2.3(2) -- public exemptions for the Contrastive Overlap Linter.
STANDARD_HTTP_STATUS_CODES: tuple[int, ...] = (
    200,
    201,
    204,
    400,
    401,
    403,
    404,
    409,
    422,
    429,
    500,
    503,
)

HTTP_METHODS: tuple[str, ...] = (
    "GET",
    "POST",
    "PUT",
    "PATCH",
    "DELETE",
    "HEAD",
    "OPTIONS",
    "TRACE",
    "CONNECT",
)

# SPEC.md §3.2.1(2) -- data/fixture extensions exempt from executable-language checks.
NON_EXECUTABLE_FIXTURE_EXTENSIONS: tuple[str, ...] = (
    ".json",
    ".jsonl",
    ".yaml",
    ".yml",
    ".toml",
    ".csv",
    ".tsv",
    ".sql",
    ".txt",
    ".md",
    ".snap",
    ".xml",
    ".png",
    ".svg",
)

# SPEC.md §3.2.1(2) -- executable extensions with no v1.0 language pack.
UNSUPPORTED_EXECUTABLE_EXTENSIONS: tuple[str, ...] = (
    ".rs",
    ".go",
    ".sh",
    ".bash",
    ".rb",
    ".java",
    ".c",
    ".cpp",
    ".h",
    ".hpp",
    ".php",
    ".cs",
    ".kt",
    ".swift",
)

# Executable / script / code extensions never permitted on the Fast Lane.
FAST_LANE_FORBIDDEN_EXTENSIONS: tuple[str, ...] = (
    ".py",
    ".pyw",
    ".pyx",
    ".pyi",
    ".js",
    ".jsx",
    ".mjs",
    ".cjs",
    ".ts",
    ".tsx",
    ".mts",
    ".cts",
    ".rs",
    ".go",
    ".sh",
    ".bash",
    ".zsh",
    ".fish",
    ".ps1",
    ".bat",
    ".cmd",
    ".rb",
    ".java",
    ".c",
    ".cc",
    ".cpp",
    ".h",
    ".hpp",
    ".php",
    ".cs",
    ".kt",
    ".swift",
    ".doctest",
)

SUPPORTED_V1_LANGUAGES: tuple[str, ...] = ("python", "typescript", "javascript")

# SPEC.md §5.1 -- lane and change_type are orthogonal axes.
VALID_LANE_CHANGE_TYPES: dict[str, frozenset[str]] = {
    "fast": frozenset({"docs_only"}),
    "standard": frozenset({"feature", "bugfix", "refactor", "bootstrap"}),
    "high-risk": frozenset({"feature", "bugfix", "refactor"}),
}

LANES: tuple[str, ...] = ("fast", "standard", "high-risk")
CHANGE_TYPES: tuple[str, ...] = (
    "feature",
    "bugfix",
    "refactor",
    "docs_only",
    "bootstrap",
)

# SPEC.md §4.3.1 fixed failure / crash normalization enums.
CRASH_NORMALIZATION_ENUMS: tuple[str, ...] = (
    "SUT_STARTUP_TIMEOUT",
    "SUT_CRASH_SIGNAL",
    "SUT_NON_JSON_OUTPUT",
    "SUT_READINESS_FAILED",
    "CASE_TIMEOUT",
    "ARCHIVE_TREE_MISMATCH",
    "DB_VIEW_TAMPERED",
)

# Step-1 build failures also must surface as sanitized fixed enums.
BUILD_FAILURE_CLASSES: tuple[str, ...] = (
    "SUT_BUILD_FAILED",
    "SUT_BUILD_TIMEOUT",
)

BEHAVIORAL_FAILURE_CLASSES: tuple[str, ...] = (
    "BEHAVIORAL_ASSERTION_FAILURE",
    "MISSING_CAPABILITY",
    "HARNESS_OR_STARTUP_FAILURE",
)

ALLOWED_FAILURE_CLASSES: tuple[str, ...] = (
    *BEHAVIORAL_FAILURE_CLASSES,
    *CRASH_NORMALIZATION_ENUMS,
    *BUILD_FAILURE_CLASSES,
    "PROPERTY_GENERATOR_FAILURE",
    "SANITIZER_LEAK_GUARD_TRIPPED",
)

# Dispute protocol (SPEC.md §6.3).
AUDIT_STATUSES: tuple[str, ...] = (
    "CLEAN",
    "FINDINGS_OPEN",
    "ADVISORY_DISPUTED",
    "ADVISORY_ESCALATED",
    "STALE_AUDIT",
    "AUDIT_UNAVAILABLE",
)
