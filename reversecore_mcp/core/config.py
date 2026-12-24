"""Configuration management using pydantic-settings.

This module provides type-safe configuration loading from environment variables
with automatic validation. Code can call ``get_config()`` to access the cached
singleton, and tests can use ``reset_config()`` for dependency injection.

Environment Variables:
    REVERSECORE_WORKSPACE: Path to workspace directory (default: current directory)
    REVERSECORE_READ_DIRS: Comma-separated list of read-only directories
    LOG_LEVEL: Logging level (default: INFO)
    LOG_FILE: Path to log file (default: <tempdir>/reversecore/app.log)
    LOG_FORMAT: Log format - "human" or "json" (default: human)
    REVERSECORE_STRUCTURED_ERRORS: Enable structured error responses (default: false)
    REVERSECORE_RATE_LIMIT: Rate limit per minute (default: 60)
    REVERSECORE_MCP_RATE_LIMIT: Rate limit per minute for /mcp
        (default: 10 times REVERSECORE_RATE_LIMIT)
    MCP_ALLOWED_HOSTS: Comma-separated host names, besides loopback, accepted in the
        Host header when no MCP_API_KEY is set
    REVERSECORE_LIEF_MAX_FILE_SIZE: Max file size for LIEF parsing (default: 1GB)
    MCP_TRANSPORT: Transport mode - "stdio", "http", "streamable-http" or "sse"
        (default: stdio)
    REVERSECORE_DEFAULT_TOOL_TIMEOUT: Default timeout in seconds (default: 120)
    REVERSECORE_R2_POOL_SIZE: Radare2 connection pool size (default: 3)
    REVERSECORE_R2_POOL_TIMEOUT: Radare2 pool connection timeout (default: 30)
    REVERSECORE_GHIDRA_MAX_PROJECTS: Max Ghidra projects to cache for multi-malware analysis (default: 3)
    REVERSECORE_STRICT_PATHS: Strict path validation mode (default: false)
    REVERSECORE_FORENSICS_MAX_RECOVERED_BYTES: Max bytes recovered per inode (default: 500MB)
"""

from __future__ import annotations

import logging
import tempfile
import threading
from enum import Enum
from pathlib import Path
from typing import Any

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class LogFormat(str, Enum):
    """Supported log formats."""

    HUMAN = "human"
    JSON = "json"


class TransportMode(str, Enum):
    """Supported MCP transport modes."""

    STDIO = "stdio"
    HTTP = "http"
    STREAMABLE_HTTP = "streamable-http"
    SSE = "sse"


class Settings(BaseSettings):
    """Application settings with environment variable support.

    All settings are loaded from environment variables with automatic
    type conversion and validation.
    """

    model_config = SettingsConfigDict(
        env_prefix="REVERSECORE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    api_key: SecretStr | None = Field(
        default=None,
        alias="MCP_API_KEY",
        description="API key for HTTP authentication",
    )

    # Workspace configuration
    workspace: Path = Field(
        default_factory=Path.cwd,
        description="Path to workspace directory for file operations",
    )
    read_dirs: str = Field(
        default="",
        alias="REVERSECORE_READ_DIRS",
        description="Comma-separated list of read-only directories",
    )
    strict_paths: bool = Field(
        default=False,
        alias="REVERSECORE_STRICT_PATHS",
        description="Enable strict path validation (raise errors for missing paths)",
    )

    # Logging configuration
    log_level: str = Field(
        default="INFO",
        alias="LOG_LEVEL",
        description="Logging level: DEBUG, INFO, WARNING, ERROR, CRITICAL",
    )
    log_file: Path = Field(
        default_factory=lambda: Path(tempfile.gettempdir()) / "reversecore" / "app.log",
        alias="LOG_FILE",
        description="Path to log file",
    )
    log_format: LogFormat = Field(
        default=LogFormat.HUMAN,
        alias="LOG_FORMAT",
        description="Log format: 'human' for readable, 'json' for structured",
    )

    # Error handling
    structured_errors: bool = Field(
        default=False,
        description="Enable structured error responses with error codes",
    )

    # Rate limiting
    rate_limit: int = Field(
        default=60,
        ge=1,
        le=1000,
        description="Rate limit (requests per minute)",
    )
    mcp_rate_limit: int | None = Field(
        default=None,
        ge=1,
        le=10_000,
        alias="REVERSECORE_MCP_RATE_LIMIT",
        description="Rate limit for /mcp (requests per minute); 10x rate_limit if unset",
    )

    # File size limits
    max_output_size: int = Field(
        default=10_000_000,
        ge=1000,
        description="Maximum output size for tools (bytes)",
    )
    lief_max_file_size: int = Field(
        default=1_000_000_000,
        ge=1_000_000,
        description="Maximum file size for LIEF parsing (bytes)",
    )
    binwalk_max_extracted_bytes: int = Field(
        default=500_000_000,
        ge=1_000_000,
        alias="BINWALK_MAX_EXTRACTED_BYTES",
        description="Maximum total bytes produced by one Binwalk extraction",
    )
    forensics_max_recovered_bytes: int = Field(
        default=500_000_000,
        ge=1,
        description="Maximum bytes recovered from one forensic inode",
    )
    binwalk_max_extracted_files: int = Field(
        default=10_000,
        ge=1,
        le=100_000,
        alias="BINWALK_MAX_EXTRACTED_FILES",
        description="Maximum file entries produced by one Binwalk extraction",
    )
    anti_analysis_max_scan_size: int = Field(
        default=10 * 1024 * 1024,
        ge=64 * 1024,
        alias="REVERSECORE_ANTI_ANALYSIS_MAX_SCAN_SIZE",
        description="Maximum bytes scanned during anti-analysis raw byte scanning",
    )
    detect_packer_max_scan_size: int = Field(
        default=20 * 1024 * 1024,
        ge=64 * 1024,
        alias="REVERSECORE_DETECT_PACKER_MAX_SCAN_SIZE",
        description="Maximum bytes scanned during detect_packer string and signature analysis",
    )

    # Transport configuration
    host: str = Field(
        default="0.0.0.0",  # nosec B104
        alias="MCP_HOST",
        description="Host interface to bind HTTP server to",
    )
    port: int = Field(
        default=8000,
        ge=1,
        le=65535,
        alias="MCP_PORT",
        description="Port to bind HTTP server to",
    )
    allowed_hosts: str = Field(
        default="",
        alias="MCP_ALLOWED_HOSTS",
        description=(
            "Comma-separated host names, besides loopback, accepted in the Host header "
            "when no API key is configured"
        ),
    )

    file_retention_minutes: int = Field(
        default=1440,  # 24 hours
        ge=60,
        alias="FILE_RETENTION_MINUTES",
        description="Retention period for temporary files (minutes)",
    )

    max_upload_size: int = Field(
        default=100_000_000,
        ge=10_000,
        alias="MAX_UPLOAD_SIZE",
        description="Maximum upload size in bytes (default 100MB)",
    )

    # Transport configuration
    mcp_transport: TransportMode = Field(
        default=TransportMode.STDIO,
        alias="MCP_TRANSPORT",
        description="MCP transport mode: 'stdio', 'http', 'streamable-http' or 'sse'",
    )

    # Timeout configuration
    default_tool_timeout: int = Field(
        default=120,
        ge=10,
        le=3600,
        description="Default timeout for tool execution (seconds)",
    )

    # R2 Pool configuration
    r2_pool_size: int = Field(
        default=3,
        ge=1,
        le=20,
        description="Number of radare2 connections in pool",
    )
    r2_pool_timeout: int = Field(
        default=30,
        ge=5,
        le=300,
        description="Timeout for acquiring radare2 connection from pool",
    )
    r2_session_max: int = Field(
        default=8,
        ge=1,
        le=64,
        description="Maximum number of persistent Radare2 file sessions",
    )
    r2_session_idle_ttl: int = Field(
        default=900,
        ge=30,
        le=86_400,
        description="Idle seconds before a Radare2 session is closed",
    )

    # Ghidra configuration
    ghidra_max_projects: int = Field(
        default=3,
        ge=1,
        le=10,
        description="Maximum number of Ghidra projects to cache (higher = more RAM)",
    )

    # Emulation configuration
    max_emulation_instructions: int = Field(
        default=1000,
        ge=1,
        le=1_000_000,
        alias="MAX_EMULATION_INSTRUCTIONS",
        description="Maximum instructions for emulation safety limit",
    )

    # AI Memory configuration
    memory_db_path: Path = Field(
        default=Path.home() / ".reversecore_mcp" / "memory.db",
        alias="MEMORY_DB_PATH",
        description="Path to AI memory SQLite database",
    )

    # Redis configuration
    redis_url: str = Field(
        default="redis://localhost:6379/0",
        alias="REDIS_URL",
        description="Redis connection URL for task queue and result caching",
    )

    # Extension plugin configuration
    plugin_dirs: str = Field(
        default="",
        alias="REVERSECORE_PLUGIN_DIRS",
        description=(
            "Comma-separated list of directories to scan for local extension plugins. "
            "Each .py file in the directory is scanned for R2ExtensionPoint / "
            "GhidraExtensionPoint subclasses."
        ),
    )
    sast_rules_path: str = Field(
        default="",
        alias="REVERSECORE_SAST_RULES_PATH",
        description="Path to a custom YAML file defining SAST rules",
    )
    r2_extensions: str = Field(
        default="",
        alias="REVERSECORE_R2_EXTENSIONS",
        description=(
            "Comma-separated list of R2 extension classes in 'module:ClassName' format. "
            "Example: mypkg.ext:MyR2Extension"
        ),
    )
    ghidra_extensions: str = Field(
        default="",
        alias="REVERSECORE_GHIDRA_EXTENSIONS",
        description=("Example: mypkg.ghidra_ext:MyGhidraExtension"),
    )

    # Sandbox configuration
    sandbox_enabled: bool = Field(
        default=False,
        alias="REVERSECORE_SANDBOX_ENABLED",
        description="Enable sandbox execution of dynamic and external analysis tools",
    )
    sandbox_mode: str = Field(
        default="auto",
        alias="REVERSECORE_SANDBOX_MODE",
        description="Sandbox mode: 'auto' (detect container vs host), 'host', 'container', or 'disabled'",
    )
    sandbox_docker_image: str = Field(
        default="reversecore-sandbox:latest",
        alias="REVERSECORE_SANDBOX_DOCKER_IMAGE",
        description="Docker image to use for Host Mode sandboxing",
    )
    sandbox_cpu_limit: float = Field(
        default=1.0,
        alias="REVERSECORE_SANDBOX_CPU_LIMIT",
        description="Max CPU cores allowed for sandbox container",
    )
    sandbox_memory_limit: str = Field(
        default="512m",
        alias="REVERSECORE_SANDBOX_MEMORY_LIMIT",
        description="Max memory limit for sandbox container (e.g. 512m)",
    )
    sandbox_pids_limit: int = Field(
        default=100,
        alias="REVERSECORE_SANDBOX_PIDS_LIMIT",
        description="Max PIDs limit for sandbox container",
    )
    sandbox_user: str = Field(
        default="nobody",
        alias="REVERSECORE_SANDBOX_USER",
        description="Non-root user for execution in Container Mode",
    )
    tool_profile: str = Field(
        default="full",
        alias="REVERSECORE_PROFILE",
        description="Tool profile to load: 'full', 'static', 'malware', 'forensics', 'vuln-research', or comma-separated plugin names",
    )
    schema_profile: str = Field(
        default="full",
        alias="REVERSECORE_SCHEMA_PROFILE",
        description="MCP schema profile: 'full' (canonical detailed schemas) or 'compact' (optimized shallow schemas for low-context LLMs)",
    )

    # ------------------------------------------------------------------
    # Threat Intelligence
    # ------------------------------------------------------------------
    vt_api_key: str = Field(
        default="",
        alias="REVERSECORE_VT_API_KEY",
        description="VirusTotal API key for IOC reputation lookups (vt_lookup tool)",
    )
    vt_request_timeout: int = Field(
        default=30,
        alias="REVERSECORE_VT_TIMEOUT",
        description="HTTP timeout for VirusTotal API requests in seconds",
    )

    # ------------------------------------------------------------------
    # Benchmark & Live Fuzzing Configuration
    # ------------------------------------------------------------------
    mock_mode: bool = Field(
        default=False,
        alias="REVERSECORE_MOCK_MODE",
        description="Enable offline mock benchmark mode",
    )
    clang_path: str = Field(
        default="",
        alias="REVERSECORE_CLANG_PATH",
        description="Custom Clang compiler path",
    )
    enable_live_fuzzing: bool = Field(
        default=True,
        alias="REVERSECORE_ENABLE_LIVE_FUZZING",
        description="Enable live Clang/ASan execution when toolchain is detected",
    )

    @field_validator("log_level")
    @classmethod
    def validate_log_level(cls, v: str) -> str:
        """Normalize and validate log level."""
        v = v.upper()
        valid_levels = {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}
        if v not in valid_levels:
            raise ValueError(f"Invalid log level: {v}. Must be one of {valid_levels}")
        return v

    @field_validator("sandbox_mode")
    @classmethod
    def validate_sandbox_mode(cls, v: str) -> str:
        """Normalize the sandbox mode so that a typo stops the server at startup.

        An empty value means ``auto``.
        """
        mode = v.strip().lower() or "auto"
        valid_modes = ("auto", "host", "container", "disabled")
        if mode not in valid_modes:
            raise ValueError(
                f"Invalid sandbox mode: {v!r}. Must be one of {', '.join(valid_modes)}"
            )
        return mode

    @field_validator("workspace", mode="before")
    @classmethod
    def expand_workspace_path(cls, v: str | Path | None) -> Path:
        """Expand and resolve workspace path."""
        if v is None or v == "":
            return Path.cwd()
        path = Path(v).expanduser().resolve()
        return path

    @field_validator("log_file", mode="before")
    @classmethod
    def expand_log_file_path(cls, v: str | Path) -> Path:
        """Expand and resolve log file path."""
        return Path(v).expanduser().resolve()

    @model_validator(mode="after")
    def validate_workspace_exists(self) -> Settings:
        """Validate workspace directory exists."""
        if self.strict_paths:
            if not self.workspace.exists():
                raise ValueError(f"Workspace directory does not exist: {self.workspace}")
            if not self.workspace.is_dir():
                raise ValueError(f"Workspace path is not a directory: {self.workspace}")
        return self

    @property
    def read_only_dirs(self) -> tuple[Path, ...]:
        """Parse and return read-only directories."""
        if not self.read_dirs:
            return ()
        parts = [s.strip() for s in self.read_dirs.split(",") if s.strip()]
        dirs = []
        for part in parts:
            path = Path(part).expanduser().resolve()
            if path.exists() and path.is_dir():
                dirs.append(path)
        return tuple(dirs)


# =============================================================================
# Legacy Config Compatibility Layer
# =============================================================================
# The following provides backward compatibility with the existing codebase
# that uses the Config dataclass interface.


class Config:
    """Wrapper class for backward compatibility with existing code.

    This class wraps the pydantic Settings model to maintain the same
    interface as the previous dataclass-based Config.
    """

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        api_key: str | None = None,
        workspace: Path | str | None = None,
        read_only_dirs: tuple[Path, ...] | None = None,
        log_level: str | None = None,
        log_file: Path | str | None = None,
        log_format: str | None = None,
        structured_errors: bool | None = None,
        rate_limit: int | None = None,
        lief_max_file_size: int | None = None,
        mcp_transport: str | None = None,
        default_tool_timeout: int | None = None,
        sandbox_enabled: bool | None = None,
        sandbox_mode: str | None = None,
        sandbox_docker_image: str | None = None,
        sandbox_cpu_limit: float | None = None,
        sandbox_memory_limit: str | None = None,
        sandbox_pids_limit: int | None = None,
        sandbox_user: str | None = None,
        mock_mode: bool | None = None,
        clang_path: str | None = None,
        enable_live_fuzzing: bool | None = None,
        tool_profile: str | None = None,
        schema_profile: str | None = None,
        _warn_deprecated: bool = True,
    ):
        """Initialize Config with optional Settings instance or individual values.

        For backward compatibility, individual values can be passed directly.
        """
        if _warn_deprecated:
            import warnings

            warnings.warn(
                "Config wrapper is deprecated. Use get_settings() directly instead of get_config().",
                DeprecationWarning,
                stacklevel=2,
            )
        if settings is not None:
            self._settings = settings
        else:
            # Build settings from individual values if provided
            env_overrides: dict[str, Any] = {}
            if api_key is not None:
                env_overrides["api_key"] = api_key
            if workspace is not None:
                env_overrides["workspace"] = Path(workspace)
            if log_level is not None:
                env_overrides["log_level"] = log_level
            if log_file is not None:
                env_overrides["log_file"] = Path(log_file)
            if log_format is not None:
                env_overrides["log_format"] = LogFormat(log_format.lower())
            if structured_errors is not None:
                env_overrides["structured_errors"] = structured_errors
            if rate_limit is not None:
                env_overrides["rate_limit"] = rate_limit
            if lief_max_file_size is not None:
                env_overrides["lief_max_file_size"] = lief_max_file_size
            if mcp_transport is not None:
                env_overrides["mcp_transport"] = TransportMode(mcp_transport.lower())
            if default_tool_timeout is not None:
                env_overrides["default_tool_timeout"] = default_tool_timeout
            if sandbox_enabled is not None:
                env_overrides["sandbox_enabled"] = sandbox_enabled
            if sandbox_mode is not None:
                env_overrides["sandbox_mode"] = sandbox_mode
            if sandbox_docker_image is not None:
                env_overrides["sandbox_docker_image"] = sandbox_docker_image
            if sandbox_cpu_limit is not None:
                env_overrides["sandbox_cpu_limit"] = sandbox_cpu_limit
            if sandbox_memory_limit is not None:
                env_overrides["sandbox_memory_limit"] = sandbox_memory_limit
            if sandbox_pids_limit is not None:
                env_overrides["sandbox_pids_limit"] = sandbox_pids_limit
            if sandbox_user is not None:
                env_overrides["sandbox_user"] = sandbox_user
            if mock_mode is not None:
                env_overrides["mock_mode"] = mock_mode
            if clang_path is not None:
                env_overrides["clang_path"] = clang_path
            if enable_live_fuzzing is not None:
                env_overrides["enable_live_fuzzing"] = enable_live_fuzzing
            if tool_profile is not None:
                env_overrides["tool_profile"] = tool_profile
            if schema_profile is not None:
                env_overrides["schema_profile"] = schema_profile

            if env_overrides:
                self._settings = Settings(**env_overrides)
            else:
                self._settings = Settings()

        # Store read_only_dirs if explicitly provided (for test overrides)
        self._read_only_dirs_override = read_only_dirs

    @property
    def workspace(self) -> Path:
        return self._settings.workspace

    @workspace.setter
    def workspace(self, val: Path | str) -> None:
        self._settings.workspace = Path(val)

    @property
    def api_key(self) -> str | None:
        value = self._settings.api_key
        return value.get_secret_value() if value else None

    @property
    def read_only_dirs(self) -> tuple[Path, ...]:
        if self._read_only_dirs_override is not None:
            return self._read_only_dirs_override
        return self._settings.read_only_dirs

    @property
    def log_level(self) -> str:
        return self._settings.log_level

    @property
    def log_file(self) -> Path:
        return self._settings.log_file

    @property
    def log_format(self) -> str:
        return self._settings.log_format.value

    @property
    def structured_errors(self) -> bool:
        return self._settings.structured_errors

    @property
    def rate_limit(self) -> int:
        return self._settings.rate_limit

    @property
    def mcp_rate_limit(self) -> int:
        return self._settings.mcp_rate_limit or self._settings.rate_limit * 10

    @property
    def allowed_hosts(self) -> tuple[str, ...]:
        return tuple(h.strip() for h in self._settings.allowed_hosts.split(",") if h.strip())

    @property
    def lief_max_file_size(self) -> int:
        return self._settings.lief_max_file_size

    @property
    def max_file_size(self) -> int:
        return self._settings.lief_max_file_size

    @property
    def max_output_size(self) -> int:
        return self._settings.max_output_size

    @property
    def binwalk_max_extracted_bytes(self) -> int:
        return self._settings.binwalk_max_extracted_bytes

    @property
    def forensics_max_recovered_bytes(self) -> int:
        return self._settings.forensics_max_recovered_bytes

    @property
    def binwalk_max_extracted_files(self) -> int:
        return self._settings.binwalk_max_extracted_files

    @property
    def anti_analysis_max_scan_size(self) -> int:
        return self._settings.anti_analysis_max_scan_size

    @property
    def detect_packer_max_scan_size(self) -> int:
        return self._settings.detect_packer_max_scan_size

    @property
    def host(self) -> str:
        return self._settings.host

    @property
    def port(self) -> int:
        return self._settings.port

    @property
    def max_upload_size(self) -> int:
        return self._settings.max_upload_size

    @property
    def file_retention_minutes(self) -> int:
        return self._settings.file_retention_minutes

    @property
    def mcp_transport(self) -> str:
        return self._settings.mcp_transport.value

    @property
    def default_tool_timeout(self) -> int:
        return self._settings.default_tool_timeout

    @property
    def r2_pool_size(self) -> int:
        return self._settings.r2_pool_size

    @property
    def r2_pool_timeout(self) -> int:
        return self._settings.r2_pool_timeout

    @property
    def r2_session_max(self) -> int:
        return self._settings.r2_session_max

    @property
    def r2_session_idle_ttl(self) -> int:
        return self._settings.r2_session_idle_ttl

    @property
    def ghidra_max_projects(self) -> int:
        return self._settings.ghidra_max_projects

    @property
    def max_emulation_instructions(self) -> int:
        return self._settings.max_emulation_instructions

    @property
    def memory_db_path(self) -> Path:
        return self._settings.memory_db_path

    @property
    def redis_url(self) -> str:
        return self._settings.redis_url

    @property
    def sast_rules_path(self) -> str:
        return self._settings.sast_rules_path

    @property
    def sandbox_enabled(self) -> bool:
        return self._settings.sandbox_enabled

    @property
    def sandbox_mode(self) -> str:
        return self._settings.sandbox_mode

    @property
    def sandbox_docker_image(self) -> str:
        return self._settings.sandbox_docker_image

    @property
    def sandbox_cpu_limit(self) -> float:
        return self._settings.sandbox_cpu_limit

    @property
    def sandbox_memory_limit(self) -> str:
        return self._settings.sandbox_memory_limit

    @property
    def sandbox_pids_limit(self) -> int:
        return self._settings.sandbox_pids_limit

    @property
    def sandbox_user(self) -> str:
        return self._settings.sandbox_user

    @property
    def tool_profile(self) -> str:
        return self._settings.tool_profile

    @property
    def schema_profile(self) -> str:
        return self._settings.schema_profile

    @property
    def mock_mode(self) -> bool:
        return self._settings.mock_mode

    @property
    def clang_path(self) -> str:
        return self._settings.clang_path

    @property
    def enable_live_fuzzing(self) -> bool:
        return self._settings.enable_live_fuzzing

    @property
    def vt_api_key(self) -> str:
        return self._settings.vt_api_key

    @property
    def vt_request_timeout(self) -> int:
        return self._settings.vt_request_timeout

    @classmethod
    def from_env(cls) -> Config:
        """Build a Config instance from environment variables."""
        return cls(Settings(), _warn_deprecated=False)

    def validate_paths(self, strict: bool = True) -> None:
        """Validate that configured directories exist and are directories."""
        logger = logging.getLogger(__name__)

        if not self.workspace.exists():
            msg = f"Workspace directory does not exist: {self.workspace}"
            if strict:
                raise ValueError(msg)
            logger.warning(msg)
        elif not self.workspace.is_dir():
            msg = f"Workspace path is not a directory: {self.workspace}"
            if strict:
                raise ValueError(msg)
            logger.warning(msg)

        for read_dir in self.read_only_dirs:
            if not read_dir.exists():
                msg = f"Read directory does not exist: {read_dir}"
                if strict:
                    raise ValueError(msg)
                logger.warning(msg)
            elif not read_dir.is_dir():
                msg = f"Read directory path is not a directory: {read_dir}"
                if strict:
                    raise ValueError(msg)
                logger.warning(msg)


# =============================================================================
# Module-level config management
# =============================================================================

_CONFIG: Config | None = None
_CONFIG_LOCK = threading.Lock()


def get_config() -> Config:
    """Return the cached Config instance, loading it on first access."""
    global _CONFIG
    if _CONFIG is None:
        with _CONFIG_LOCK:
            if _CONFIG is None:
                _CONFIG = Config.from_env()
    return _CONFIG


def get_settings() -> Settings:
    """Return the underlying pydantic Settings instance."""
    return get_config()._settings


def reset_config() -> Config:
    """Reload configuration from the current environment (primarily for tests)."""
    global _CONFIG
    with _CONFIG_LOCK:
        _CONFIG = Config.from_env()
    try:
        from reversecore_mcp.core import security

        security.refresh_workspace_config()
    except Exception as e:
        logging.getLogger(__name__).debug("refresh_workspace_config skipped: %s", e)
    return _CONFIG


def reload_settings() -> Config:
    """Backward-compatible alias for legacy test helpers."""
    return reset_config()
