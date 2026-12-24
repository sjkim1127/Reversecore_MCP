"""
Malware Analysis Report Tools for Reversecore_MCP

Features:
- OS-level timestamp (no AI hallucination)
- Session tracking (start/end time, duration)
- Timezone support (UTC, local, custom)
- IOC collection during analysis
- Template-based report generation
- Environment variable support for email configuration
"""

import hashlib
import logging
import os
import platform
import re
import threading
import uuid
from datetime import datetime, timedelta, timezone
from email import encoders
from email.mime.base import MIMEBase
from email.mime.multipart import MIMEMultipart
from email.mime.text import MIMEText
from pathlib import Path

import aiofiles
import aiosmtplib

from reversecore_mcp.core import json_utils
from reversecore_mcp.core.exceptions import ReversecoreError, ValidationError
from reversecore_mcp.core.security import validate_file_path
from reversecore_mcp.tools.report.email import (
    EmailConfig,
    load_quick_contacts_from_env,
)

# Use optimized JSON implementation (3-5x faster than standard json)
# Import session and email utilities from submodules
from reversecore_mcp.tools.report.session import (
    TIMEZONE_ABBRS,
    TIMEZONE_OFFSETS,
    AnalysisSession,
    get_timezone,
)

logger = logging.getLogger(__name__)


def resolve_report_path(output_dir: Path, report_id: str) -> Path | None:
    """Look up a report by a strict ID without deriving a path from caller input."""
    if (
        not report_id
        or len(report_id) > 128
        or not report_id.isascii()
        or not all(ch.isalnum() or ch in "_-" for ch in report_id)
    ):
        return None

    report_root = output_dir.resolve()
    for candidate in output_dir.glob("*.md"):
        if candidate.stem != report_id or candidate.is_symlink():
            continue
        try:
            report_path = candidate.resolve(strict=True)
            report_path.relative_to(report_root)
            if report_path.is_file():
                return report_path
        except (OSError, RuntimeError, ValueError):
            continue
    return None


# Plain "local@domain" only: no display names, commas, whitespace or control characters
_EMAIL_ADDRESS_PATTERN = re.compile(r"^[A-Za-z0-9._%+\-]{1,64}@[A-Za-z0-9.\-]{1,255}\Z")

__all__ = ["ReportTools"]

# Built-in templates, shipped as package data
_PACKAGED_TEMPLATE_DIR = Path(__file__).resolve().parent / "templates"
# Operators can mount their own templates here in a container
_CONTAINER_TEMPLATE_DIR = Path("/app/templates/reports")
# Names that earlier versions of the tool description advertised
_TEMPLATE_ALIASES = {
    "executive_summary": "executive_brief",
    "ioc_report": "ioc_summary",
    "quick_scan": "quick_triage",
}
_PLACEHOLDER_PATTERN = re.compile(r"\{\{(\w+)\}\}")
# Placeholders that only a readable sample file can fill
_SAMPLE_FIELDS = (
    "FILENAME",
    "FILEPATH",
    "FILESIZE",
    "FILESIZE_HR",
    "MD5",
    "SHA1",
    "SHA256",
    "FILE_CREATED",
    "FILE_MODIFIED",
    "FILE_TYPE",
)
_REPORT_ID_ATTEMPTS = 5


def default_template_dir() -> Path:
    """Return the mounted container templates if present, else the packaged ones."""
    if any(_CONTAINER_TEMPLATE_DIR.glob("*.md")):
        return _CONTAINER_TEMPLATE_DIR
    return _PACKAGED_TEMPLATE_DIR


def _resolve_sample(path: str) -> Path:
    """Resolve a sample path as the tools that read it do: against the workspace."""
    try:
        return validate_file_path(path)
    except ReversecoreError:
        return Path(path).resolve()


def _is_same_file(path: str, other: str | None) -> bool:
    """Whether two sample paths name the same file."""
    if other is None:
        return False
    try:
        return _resolve_sample(path) == _resolve_sample(other)
    except (OSError, RuntimeError, ValueError):
        return False


def _format_utc_offset(offset: timedelta) -> str:
    """Format a UTC offset as ``UTC+H`` or ``UTC-H:MM``."""
    total_seconds = int(offset.total_seconds())
    sign = "+" if total_seconds >= 0 else "-"
    hours, remainder = divmod(abs(total_seconds), 3600)
    minutes = remainder // 60
    suffix = f":{minutes:02d}" if minutes else ""
    return f"UTC{sign}{hours}{suffix}"


def _offset_hours(offset: timedelta) -> int | float:
    """Return an offset in hours, preserving the legacy integer form."""
    hours = offset.total_seconds() / 3600
    return int(hours) if hours.is_integer() else hours


def _timezone_abbreviation(local_dt: datetime, tz_name: str) -> str:
    """Use the converted datetime's abbreviation, with a display fallback."""
    return local_dt.tzname() or TIMEZONE_ABBRS.get(tz_name, "")


class ReportTools:
    """
    Malware Analysis Report Generation Tools

    Features:
    - OS-level accurate timestamps
    - Analysis session tracking
    - Multi-timezone support
    - Auto hash calculation
    - Template-based report generation
    - Email delivery support
    """

    def __init__(
        self,
        template_dir: Path,
        output_dir: Path,
        default_timezone: str = "UTC",
        email_config: EmailConfig | None = None,
    ):
        self.template_dir = Path(template_dir)
        self.output_dir = Path(output_dir)
        try:
            self.output_dir.mkdir(parents=True, exist_ok=True)
        except OSError:
            # Fallback to local 'reports' if workspace reports is not writable
            self.output_dir = Path("reports")
            try:
                self.output_dir.mkdir(parents=True, exist_ok=True)
            except OSError:
                pass

        self.default_timezone = default_timezone
        self.timezone_offset: int | float = TIMEZONE_OFFSETS.get(default_timezone, 0)

        # Active session management
        self.sessions: dict[str, AnalysisSession] = {}
        self.current_session_id: str | None = None
        self.session_owners: dict[str, str] = {}
        self.current_sessions_by_owner: dict[str, str] = {}
        # What a report without session_id means once the current session has ended
        self.last_ended_session_id: str | None = None
        self.last_ended_by_owner: dict[str, str] = {}

        # Email configuration
        self.email_config = email_config or EmailConfig()

        # Quick contacts list
        self.quick_contacts: dict[str, dict[str, str]] = {}

    # =========================================================================
    # Timezone Management
    # =========================================================================

    def set_timezone(self, tz: str) -> dict:
        """
        Set default timezone.

        Args:
            tz: Timezone name (UTC, Asia/Seoul, America/New_York, etc.)
        """
        if tz not in TIMEZONE_OFFSETS:
            return {
                "success": False,
                "error": f"Unknown timezone: {tz}",
                "available": list(TIMEZONE_OFFSETS.keys()),
            }

        local_now = datetime.now(timezone.utc).astimezone(get_timezone(tz))
        offset = local_now.utcoffset() or timedelta(0)
        self.default_timezone = tz
        self.timezone_offset = _offset_hours(offset)
        return {
            "success": True,
            "timezone": tz,
            "utc_offset": _format_utc_offset(offset),
            "abbreviation": _timezone_abbreviation(local_now, tz),
            "current_time": f"{local_now.strftime('%Y-%m-%d %H:%M:%S')} ({_timezone_abbreviation(local_now, tz)})",
        }

    def get_timezone_info(self) -> dict:
        """Return current timezone configuration info"""
        utc_now = datetime.now(timezone.utc)
        current_local = utc_now.astimezone(get_timezone(self.default_timezone))
        current_offset = current_local.utcoffset() or timedelta(0)
        available_timezones = {}
        for name in TIMEZONE_OFFSETS:
            local_dt = utc_now.astimezone(get_timezone(name))
            offset = local_dt.utcoffset() or timedelta(0)
            available_timezones[name] = {
                "offset": _format_utc_offset(offset),
                "abbreviation": _timezone_abbreviation(local_dt, name),
            }

        return {
            "current_timezone": self.default_timezone,
            "utc_offset": _offset_hours(current_offset),
            "abbreviation": _timezone_abbreviation(current_local, self.default_timezone),
            "available_timezones": available_timezones,
        }

    def _get_local_time(self) -> datetime:
        """Get current time in configured timezone"""
        utc_now = datetime.now(timezone.utc)
        return utc_now.astimezone(get_timezone(self.default_timezone))

    def _format_time(
        self, dt: datetime | None, include_tz: bool = True, tz_name: str | None = None
    ) -> str:
        """Format datetime to configured timezone"""
        if dt is None:
            return ""
        target_tz_name = tz_name or self.default_timezone
        local_dt = dt.astimezone(get_timezone(target_tz_name))

        if include_tz:
            abbr = _timezone_abbreviation(local_dt, target_tz_name)
            return f"{local_dt.strftime('%Y-%m-%d %H:%M:%S')} ({abbr})"
        return local_dt.strftime("%Y-%m-%d %H:%M:%S")

    # =========================================================================
    # Timestamp Generation
    # =========================================================================

    def get_timestamp_data(self, tz_name: str | None = None) -> dict:
        """
        Generate accurate timestamp data at OS level.
        Provided directly from server to prevent AI from guessing dates.
        """
        target_tz_name = tz_name or self.default_timezone
        utc_now = datetime.now(timezone.utc)
        local_now = utc_now.astimezone(get_timezone(target_tz_name))
        offset = local_now.utcoffset() or timedelta(0)
        abbr = _timezone_abbreviation(local_now, target_tz_name)

        return {
            # For Report ID generation
            "report_id": f"MAR-{local_now.strftime('%Y%m%d-%H%M%S')}",
            # Date formats (ISO, localized)
            "date": local_now.strftime("%Y-%m-%d"),
            "date_long": local_now.strftime("%B %d, %Y"),  # December 05, 2025
            "date_short": local_now.strftime("%d %b %Y"),  # 05 Dec 2025
            "date_eu": local_now.strftime("%d/%m/%Y"),  # 05/12/2025
            "date_us": local_now.strftime("%m/%d/%Y"),  # 12/05/2025
            # Time formats
            "time": local_now.strftime("%H:%M:%S"),
            "time_12h": local_now.strftime("%I:%M:%S %p"),  # 02:30:45 PM
            "datetime": local_now.strftime("%Y-%m-%d %H:%M:%S"),
            "datetime_full": self._format_time(utc_now, tz_name=target_tz_name),
            "datetime_iso": local_now.isoformat(),
            # UTC based
            "datetime_utc": utc_now.strftime("%Y-%m-%d %H:%M:%S UTC"),
            "timestamp_unix": int(utc_now.timestamp()),
            # Individual fields
            "year": local_now.strftime("%Y"),
            "month": local_now.strftime("%m"),
            "month_name": local_now.strftime("%B"),  # December
            "month_name_short": local_now.strftime("%b"),  # Dec
            "day": local_now.strftime("%d"),
            "weekday": local_now.strftime("%A"),  # Thursday
            "weekday_short": local_now.strftime("%a"),  # Thu
            # Timezone info
            "timezone": target_tz_name,
            "timezone_abbr": abbr,
            "timezone_offset": _format_utc_offset(offset),
            # System info
            "hostname": platform.node(),
            "platform": platform.system(),
        }

    async def get_current_time(self) -> dict:
        """Return current system time info (for MCP Tool)"""
        return self.get_timestamp_data()

    # =========================================================================
    # Session Management
    # =========================================================================

    async def start_session(
        self,
        sample_path: str | None = None,
        analyst: str = "Security Researcher",
        severity: str = "medium",
        malware_family: str | None = None,
        tags: list[str] | None = None,
        owner_id: str | None = None,
    ) -> dict:
        """
        Start a new analysis session.

        Args:
            sample_path: Path to the sample file
            analyst: Analyst name
            severity: Severity level (low, medium, high, critical)
            malware_family: Malware family name
            tags: Tag list
            owner_id: Optional caller identity used to isolate MCP sessions.

        Returns:
            Session information
        """
        session_id = f"SES-{uuid.uuid4().hex[:8].upper()}"

        session = AnalysisSession(
            session_id=session_id,
            sample_path=sample_path,
            sample_name=Path(sample_path).name if sample_path else None,
            analyst=analyst,
            severity=severity,
            malware_family=malware_family,
        )

        if tags:
            for tag in tags:
                session.add_tag(tag)

        session.start()

        warnings: list[str] = []

        # Auto-calculate sample hashes
        if sample_path:
            sample_info = await self._extract_sample_info(sample_path)
            session.findings["sample_info"] = sample_info
            if "error" in sample_info:
                warnings.append(
                    f"Sample '{sample_info['filename']}' was not read: {sample_info['error']}. "
                    "No hashes were recorded for this session."
                )

            # Auto-add hashes to IOC
            for hash_type in ["md5", "sha1", "sha256"]:
                if hash_type in sample_info:
                    session.add_ioc("hashes", f"{hash_type.upper()}: {sample_info[hash_type]}")

        # Hash extraction above can yield to another concurrent start. Recheck
        # the short public ID immediately before storing to avoid replacing its
        # owner or session data after a collision.
        while session_id in self.sessions:
            session_id = f"SES-{uuid.uuid4().hex[:8].upper()}"
            session.session_id = session_id

        self.sessions[session_id] = session
        if owner_id is None:
            self.current_session_id = session_id
        else:
            self.session_owners[session_id] = owner_id
            self.current_sessions_by_owner[owner_id] = session_id

        return {
            "success": True,
            "session_id": session_id,
            "started_at": self._format_time(session.started_at),
            "started_at_utc": session.started_at.strftime("%Y-%m-%d %H:%M:%S UTC")
            if session.started_at
            else "",
            "sample": session.sample_name,
            "analyst": analyst,
            "severity": severity,
            "malware_family": malware_family,
            "message": f"Analysis session started. Use session_id '{session_id}' to track.",
            "warnings": warnings,
        }

    def _resolve_session_id(
        self, session_id: str | None, owner_id: str | None = None
    ) -> str | None:
        """Resolve a requested or current session within its owner boundary."""
        if session_id:
            if owner_id is not None and self.session_owners.get(session_id) != owner_id:
                return None
            return session_id
        if owner_id is None:
            return self.current_session_id
        return self.current_sessions_by_owner.get(owner_id)

    def _session_ids_for_owner(self, owner_id: str | None = None) -> list[str]:
        """Return session IDs visible to an owner, or all IDs for trusted callers."""
        if owner_id is None:
            return list(self.sessions)
        return [sid for sid in self.sessions if self.session_owners.get(sid) == owner_id]

    async def end_session(
        self,
        session_id: str | None = None,
        status: str = "completed",
        summary: str | None = None,
        owner_id: str | None = None,
    ) -> dict:
        """
        End an analysis session.

        Args:
            session_id: Session ID (uses current session if not provided)
            status: End status (completed, aborted)
            summary: Analysis summary
            owner_id: Optional caller identity used to isolate MCP sessions.
        """
        sid = self._resolve_session_id(session_id, owner_id)

        if not sid or sid not in self.sessions:
            return {"success": False, "error": "No active session found"}

        session = self.sessions[sid]
        session.end(status)
        session_owner = self.session_owners.get(sid)
        if session_owner is None:
            self.last_ended_session_id = sid
        else:
            self.last_ended_by_owner[session_owner] = sid

        if summary:
            session.findings["summary"] = summary

        result = {
            "success": True,
            "session_id": sid,
            "status": status,
            "started_at": self._format_time(session.started_at),
            "ended_at": self._format_time(session.ended_at),
            "duration": session.get_duration_str(),
            "severity": session.severity,
            "malware_family": session.malware_family,
            "iocs_collected": sum(len(v) for v in session.iocs.values()),
            "mitre_techniques": len(session.mitre_techniques),
            "notes": len(session.notes),
            "tags": session.tags,
        }

        if owner_id is None:
            if sid == self.current_session_id:
                self.current_session_id = None
        elif self.current_sessions_by_owner.get(owner_id) == sid:
            self.current_sessions_by_owner.pop(owner_id, None)

        return result

    async def get_session_info(
        self, session_id: str | None = None, owner_id: str | None = None
    ) -> dict:
        """Query session status"""
        sid = self._resolve_session_id(session_id, owner_id)

        if not sid or sid not in self.sessions:
            return {
                "success": False,
                "error": "No session found",
                "active_sessions": self._session_ids_for_owner(owner_id),
            }

        session = self.sessions[sid]
        info = session.to_dict()

        # 포맷된 시간 추가
        if session.started_at:
            info["started_at_formatted"] = self._format_time(session.started_at)
        if session.ended_at:
            info["ended_at_formatted"] = self._format_time(session.ended_at)

        current_sid = (
            self.current_session_id
            if owner_id is None
            else self.current_sessions_by_owner.get(owner_id)
        )
        info["is_current"] = sid == current_sid

        return {"success": True, "session": info}

    async def add_session_ioc(
        self,
        ioc_type: str,
        value: str,
        session_id: str | None = None,
        owner_id: str | None = None,
    ) -> dict:
        """Add IOC to session"""
        sid = self._resolve_session_id(session_id, owner_id)

        if not sid or sid not in self.sessions:
            return {"success": False, "error": "No active session"}

        session = self.sessions[sid]
        valid_types = list(session.iocs.keys())

        if ioc_type not in valid_types:
            return {
                "success": False,
                "error": f"Invalid IOC type: {ioc_type}",
                "valid_types": valid_types,
            }

        added = session.add_ioc(ioc_type, value)

        return {
            "success": True,
            "added": added,
            "ioc": {"type": ioc_type, "value": value},
            "message": "IOC added" if added else "IOC already exists",
            "total_iocs": sum(len(v) for v in session.iocs.values()),
        }

    async def add_session_note(
        self,
        note: str,
        category: str = "general",
        session_id: str | None = None,
        owner_id: str | None = None,
    ) -> dict:
        """Add analysis note to session"""
        sid = self._resolve_session_id(session_id, owner_id)

        if not sid or sid not in self.sessions:
            return {"success": False, "error": "No active session"}

        session = self.sessions[sid]
        session.add_note(note, category)

        return {
            "success": True,
            "note_added": note[:100] + "..." if len(note) > 100 else note,
            "category": category,
            "timestamp": self._format_time(datetime.now(timezone.utc)),
            "total_notes": len(session.notes),
        }

    async def add_session_mitre(
        self,
        technique_id: str,
        technique_name: str,
        tactic: str,
        session_id: str | None = None,
        owner_id: str | None = None,
    ) -> dict:
        """Add MITRE ATT&CK technique to session"""
        sid = self._resolve_session_id(session_id, owner_id)

        if not sid or sid not in self.sessions:
            return {"success": False, "error": "No active session"}

        session = self.sessions[sid]
        session.add_mitre(technique_id, technique_name, tactic)

        return {
            "success": True,
            "added": f"{technique_id} - {technique_name}",
            "tactic": tactic,
            "total_techniques": len(session.mitre_techniques),
        }

    async def add_session_tag(
        self, tag: str, session_id: str | None = None, owner_id: str | None = None
    ) -> dict:
        """Add tag to session"""
        sid = self._resolve_session_id(session_id, owner_id)

        if not sid or sid not in self.sessions:
            return {"success": False, "error": "No active session"}

        session = self.sessions[sid]
        session.add_tag(tag)

        return {"success": True, "tag_added": tag, "all_tags": session.tags}

    async def set_session_severity(
        self, severity: str, session_id: str | None = None, owner_id: str | None = None
    ) -> dict:
        """Set session severity"""
        sid = self._resolve_session_id(session_id, owner_id)

        if not sid or sid not in self.sessions:
            return {"success": False, "error": "No active session"}

        valid_severities = ["low", "medium", "high", "critical"]
        if severity.lower() not in valid_severities:
            return {
                "success": False,
                "error": f"Invalid severity: {severity}",
                "valid_severities": valid_severities,
            }

        session = self.sessions[sid]
        session.severity = severity.lower()

        return {"success": True, "severity": session.severity, "session_id": sid}

    async def list_sessions(self, owner_id: str | None = None) -> dict:
        """List sessions visible to the optional owner."""
        sessions_list = []

        visible_session_ids = self._session_ids_for_owner(owner_id)
        for sid in visible_session_ids:
            session = self.sessions[sid]
            sessions_list.append(
                {
                    "session_id": sid,
                    "sample": session.sample_name,
                    "status": session.status,
                    "severity": session.severity,
                    "malware_family": session.malware_family,
                    "started_at": (
                        self._format_time(session.started_at) if session.started_at else None
                    ),
                    "duration": session.get_duration_str(),
                    "iocs_count": sum(len(v) for v in session.iocs.values()),
                    "is_current": sid
                    == (
                        self.current_session_id
                        if owner_id is None
                        else self.current_sessions_by_owner.get(owner_id)
                    ),
                }
            )

        return {
            "total": len(sessions_list),
            "current_session": (
                self.current_session_id
                if owner_id is None
                else self.current_sessions_by_owner.get(owner_id)
            ),
            "sessions": sessions_list,
        }

    # =========================================================================
    # Report Generation
    # =========================================================================

    async def create_report(
        self,
        template_type: str = "full_analysis",
        session_id: str | None = None,
        sample_path: str | None = None,
        analyst: str = "Security Researcher",
        classification: str = "TLP:AMBER",
        custom_fields: dict | None = None,
        output_format: str = "markdown",
        timezone: str | None = None,  # Add per-request timezone
        owner_id: str | None = None,
    ) -> dict:
        """
        Generate an analysis report.

        Session data comes from ``session_id``, else the current session, else the
        most recently ended one if ``sample_path`` does not name another file.

        ``output_format`` is "markdown" (alias "md") or "json". The Markdown report is
        always stored; "json" additionally stores and returns its structured form.
        """
        sid = self._resolve_session_id(session_id, owner_id)
        if session_id and sid not in self.sessions:
            return {"success": False, "error": "No active session found"}

        requested_format = output_format.strip().lower()
        if requested_format not in ("markdown", "md", "json"):
            return {
                "success": False,
                "error": f"Unsupported output_format: {output_format!r}. Use 'markdown' or 'json'.",
            }

        # 타임스탬프 생성 (서버 시간 기준, 타임존 지정 가능)
        ts = self.get_timestamp_data(tz_name=timezone)

        # 템플릿 로드 (Prevent path traversal)
        template_type = Path(template_type).name
        template_path = self.template_dir / f"{template_type}.md"
        if not template_path.exists() and template_type in _TEMPLATE_ALIASES:
            template_type = _TEMPLATE_ALIASES[template_type]
            template_path = self.template_dir / f"{template_type}.md"
        if not template_path.exists():
            available = [f.stem for f in self.template_dir.glob("*.md")]
            return {
                "success": False,
                "error": f"Template not found: {template_type}",
                "available_templates": available,
            }

        async with aiofiles.open(template_path, encoding="utf-8") as f:
            template = await f.read()

        # Basic fields
        fields = {
            "DATE": ts["date"],
            "DATE_LONG": ts["date_long"],
            "DATE_SHORT": ts["date_short"],
            "DATE_EU": ts["date_eu"],
            "DATE_US": ts["date_us"],
            "DATETIME": ts["datetime"],
            "DATETIME_FULL": ts["datetime_full"],
            "DATETIME_UTC": ts["datetime_utc"],
            "TIMESTAMP": str(ts["timestamp_unix"]),
            "YEAR": ts["year"],
            "MONTH": ts["month"],
            "MONTH_NAME": ts["month_name"],
            "MONTH_NAME_SHORT": ts["month_name_short"],
            "DAY": ts["day"],
            "WEEKDAY": ts["weekday"],
            "WEEKDAY_SHORT": ts["weekday_short"],
            "TIME": ts["time"],
            "TIME_12H": ts["time_12h"],
            "TIMEZONE": ts["timezone"],
            "TIMEZONE_ABBR": ts["timezone_abbr"],
            "ANALYST": analyst,
            "CLASSIFICATION": classification,
            "GENERATED_BY": "Reversecore_MCP",
            "HOSTNAME": ts["hostname"],
        }

        # Merge session data
        warnings: list[str] = []
        if sid is None:
            sid = self._ended_session_for_report(owner_id, sample_path, warnings)
        session = self.sessions.get(sid) if sid else None
        if session is None and not sample_path:
            warnings.append(
                "No analysis session is attached to this report: it lists no IOCs, "
                "MITRE techniques or notes."
            )

        if session:
            fields.update(
                {
                    "SESSION_ID": session.session_id,
                    "SESSION_STATUS": session.status,
                    "SEVERITY": session.severity.upper(),
                    "SEVERITY_EMOJI": self._get_severity_emoji(session.severity),
                    "MALWARE_FAMILY": session.malware_family or "Unknown",
                    "ANALYSIS_START": (
                        self._format_time(session.started_at) if session.started_at else "N/A"
                    ),
                    "ANALYSIS_END": (
                        self._format_time(session.ended_at) if session.ended_at else "In Progress"
                    ),
                    "ANALYSIS_DURATION": session.get_duration_str(),
                    "TAGS": ", ".join(session.tags) if session.tags else "None",
                }
            )

            # IOC 블록 생성
            fields["IOCS_YAML"] = self._format_iocs_yaml(session.iocs)
            fields["IOCS_MARKDOWN"] = self._format_iocs_markdown(session.iocs)
            fields["IOCS_COUNT"] = str(sum(len(v) for v in session.iocs.values()))

            # MITRE 테이블 생성
            fields["MITRE_TABLE"] = self._format_mitre_table(session.mitre_techniques)
            fields["MITRE_COUNT"] = str(len(session.mitre_techniques))

            # 노트 섹션
            fields["ANALYSIS_NOTES"] = self._format_notes(session.notes)
            fields["NOTES_COUNT"] = str(len(session.notes))

            # 요약
            fields["SUMMARY"] = session.findings.get("summary", "_No summary provided._")

        # 샘플 정보: the session's readable sample wins over an explicitly passed path
        sample_info = session.findings.get("sample_info") if session else None
        if sample_path and (sample_info is None or "error" in sample_info):
            sample_info = await self._extract_sample_info(sample_path)
        if sample_info:
            fields.update({k.upper(): str(v) for k, v in sample_info.items()})

        # 커스텀 필드
        if custom_fields:
            fields.update({k.upper(): str(v) for k, v in custom_fields.items()})

        # 기본값 설정 (템플릿 변수가 치환되지 않은 경우)
        default_values = {
            "SEVERITY": "MEDIUM",
            "SEVERITY_EMOJI": "🟡",
            "MALWARE_FAMILY": "Unknown",
            "TAGS": "None",
            "IOCS_YAML": "# No IOCs collected",
            "IOCS_MARKDOWN": "_No IOCs collected._",
            "IOCS_COUNT": "0",
            "MITRE_TABLE": "| - | - | - |",
            "MITRE_COUNT": "0",
            "ANALYSIS_NOTES": "_No notes recorded._",
            "NOTES_COUNT": "0",
            "SUMMARY": "_No summary provided._",
            "SESSION_ID": "N/A",
            "SESSION_STATUS": "N/A",
            "ANALYSIS_START": "N/A",
            "ANALYSIS_END": "N/A",
            "ANALYSIS_DURATION": "N/A",
            **dict.fromkeys(_SAMPLE_FIELDS, "N/A"),
        }

        for key, default in default_values.items():
            if key not in fields:
                fields[key] = default

        placeholders = set(_PLACEHOLDER_PATTERN.findall(template))
        if sample_info and "error" in sample_info:
            warnings.append(
                f"Sample '{sample_info['filename']}' was not read: {sample_info['error']}. "
                "Hash and file fields are N/A."
            )
        elif not sample_info and placeholders & set(_SAMPLE_FIELDS):
            warnings.append(
                "No sample file is attached to this report; hash and file fields are N/A."
            )
        unfilled = sorted(placeholders - set(fields) - {"REPORT_ID"})
        if unfilled:
            warnings.append(f"Unfilled template placeholders: {', '.join(unfilled)}")

        # 템플릿 치환 및 리포트 저장
        written = await self._write_new_report(template, fields, ts["report_id"])
        if written is None:
            return {"success": False, "error": "Could not allocate an unused report ID"}
        report_id, report, output_path = written

        content, content_path = report, output_path
        if requested_format == "json":
            from reversecore_mcp.tools.report.converter import markdown_to_json

            content = json_utils.dumps(markdown_to_json(report, report_id), indent=2)
            content_path = output_path.with_suffix(".json")
            async with aiofiles.open(content_path, mode="x", encoding="utf-8") as f:
                await f.write(content)

        result = {
            "success": True,
            "report_id": report_id,
            "path": str(content_path),
            "template": template_type,
            "session_id": sid,
            "generated_at": ts["datetime_full"],
            "timezone": ts["timezone"],
            "fields_filled": len({"REPORT_ID", *fields}),
            "output_format": "json" if requested_format == "json" else "markdown",
            "warnings": warnings,
            "report_content": content,  # 미리보기용
        }
        if requested_format == "json":
            result["markdown_path"] = str(output_path)
        return result

    def _ended_session_for_report(
        self, owner_id: str | None, sample_path: str | None, warnings: list[str]
    ) -> str | None:
        """Choose the ended session a report without a session_id refers to.

        Args:
            owner_id: Caller identity; only that caller's sessions are considered.
            sample_path: Sample the report was requested for, if any.
            warnings: Receives a note on which session was used or left out.

        Returns:
            The session ID, or None if no ended session applies.
        """
        sid = (
            self.last_ended_session_id
            if owner_id is None
            else self.last_ended_by_owner.get(owner_id)
        )
        session = self.sessions.get(sid) if sid else None
        if session is None:
            return None

        if sample_path and not _is_same_file(sample_path, session.sample_path):
            warnings.append(
                f"Ended session {sid} was not included because it was not started for this "
                f"sample. Pass session_id='{sid}' to include it."
            )
            return None

        warnings.append(
            f"No session is active; this report uses the most recently ended session {sid} "
            f"(status: {session.status}). Pass session_id to choose another one."
        )
        return sid

    async def _write_new_report(
        self, template: str, fields: dict[str, str], timestamp_id: str
    ) -> tuple[str, str, Path] | None:
        """Render the template under a new report ID, never replacing an existing file.

        Returns:
            (report_id, report, path), or None if no unused ID was found.
        """
        for _ in range(_REPORT_ID_ATTEMPTS):
            report_id = f"{timestamp_id}-{uuid.uuid4().hex[:8]}"
            report = template
            for key, value in {"REPORT_ID": report_id, **fields}.items():
                report = report.replace(f"{{{{{key}}}}}", value)

            output_path = self.output_dir / f"{report_id}.md"
            try:
                async with aiofiles.open(output_path, mode="x", encoding="utf-8") as f:
                    await f.write(report)
            except FileExistsError:
                continue
            return report_id, report, output_path
        return None

    async def list_templates(self) -> dict:
        """List available templates"""
        templates = []

        for f in self.template_dir.glob("*.md"):
            async with aiofiles.open(f, encoding="utf-8") as tf:
                content = await tf.read()
            # 첫 줄에서 설명 추출 (<!-- description --> 형식)
            desc = ""
            if content.startswith("<!--"):
                end = content.find("-->")
                if end > 0:
                    desc = content[4:end].strip()

            templates.append({"name": f.stem, "description": desc, "path": str(f)})

        return {"total": len(templates), "templates": templates}

    async def get_report(self, report_id: str) -> dict:
        """Retrieve a generated report without deriving a path from user input."""
        report_path = resolve_report_path(self.output_dir, report_id)
        if report_path is None:
            return {
                "success": False,
                "error": "Invalid report ID or report not found",
                "available_reports": [f.stem for f in self.output_dir.glob("*.md")],
            }

        async with aiofiles.open(report_path, encoding="utf-8") as f:
            content = await f.read()

        return {
            "success": True,
            "report_id": report_id,
            "path": str(report_path),
            "content": content,
            "size": len(content),
        }

    async def list_reports(self) -> dict:
        """List generated reports"""
        reports = []

        for f in self.output_dir.glob("*.md"):
            stat = f.stat()
            reports.append(
                {
                    "report_id": f.stem,
                    "path": str(f),
                    "size": stat.st_size,
                    "created": datetime.fromtimestamp(stat.st_ctime).isoformat(),
                    "modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                }
            )

        # 최신순 정렬
        reports.sort(key=lambda x: str(x.get("created", "")), reverse=True)

        return {"total": len(reports), "reports": reports}

    # =========================================================================
    # Email / Delivery
    # =========================================================================

    async def get_email_status(self) -> dict:
        """Check email configuration status"""
        return {
            "configured": self.email_config.is_configured,
            "smtp_server": self.email_config.smtp_server or "(not set)",
            "smtp_port": self.email_config.smtp_port,
            "username": self.email_config.username or "(not set)",
            "use_tls": self.email_config.use_tls,
            "sender_name": self.email_config.sender_name,
            "quick_contacts_count": len(self.quick_contacts),
            "hint": (
                "Set environment variables or use configure_report_email tool"
                if not self.email_config.is_configured
                else None
            ),
        }

    async def configure_email(
        self,
        smtp_server: str,
        smtp_port: int = 587,
        username: str = "",
        password: str = "",
        use_tls: bool = True,
        sender_name: str = "Reversecore_MCP",
    ) -> dict:
        """Configure email settings (runtime override, takes precedence over env vars)"""
        self.email_config = EmailConfig(
            smtp_server=smtp_server,
            smtp_port=smtp_port,
            username=username,
            password=password,
            use_tls=use_tls,
            sender_name=sender_name,
        )

        return {
            "success": True,
            "smtp_server": smtp_server,
            "smtp_port": smtp_port,
            "use_tls": use_tls,
            "sender_name": sender_name,
            "configured": self.email_config.is_configured,
            "message": "Email configuration updated (runtime override)",
        }

    async def add_quick_contact(
        self, name: str, email: str, role: str = "Security Analyst"
    ) -> dict:
        """Add quick contact"""
        self.quick_contacts[name] = {"email": email, "role": role}

        return {
            "success": True,
            "contact": {"name": name, "email": email, "role": role},
            "total_contacts": len(self.quick_contacts),
        }

    async def list_quick_contacts(self) -> dict:
        """List quick contacts"""
        return {
            "total": len(self.quick_contacts),
            "contacts": [{"name": name, **info} for name, info in self.quick_contacts.items()],
        }

    async def send_report(
        self,
        report_id: str,
        recipients: list[str],
        subject: str | None = None,
        message: str | None = None,
        include_attachment: bool = True,
    ) -> dict:
        """
        Send a report via email.

        Args:
            report_id: Report ID to send
            recipients: List of recipient email addresses
            subject: Email subject (auto-generated by default)
            message: Email body
            include_attachment: Whether to attach the report file
        """
        # 리포트 확인 (Prevent path traversal)
        report_path = resolve_report_path(self.output_dir, report_id)
        if report_path is None:
            return {"success": False, "error": f"Report not found: {report_id}"}

        # 이메일 설정 확인
        if not self.email_config.is_configured:
            return {
                "success": False,
                "error": "Email not configured. Set environment variables (REPORT_SMTP_SERVER, REPORT_SMTP_USERNAME, REPORT_SMTP_PASSWORD) or use configure_report_email tool.",
                "hint": "Copy .env.example to .env and fill in your SMTP settings",
            }

        # 빠른 연락처 이름을 이메일로 변환
        resolved_recipients = []
        for r in recipients:
            address = self.quick_contacts[r]["email"] if r in self.quick_contacts else r
            if not _EMAIL_ADDRESS_PATTERN.match(address):
                return {"success": False, "error": f"Invalid recipient address: {r!r}"}
            resolved_recipients.append(address)
        if not resolved_recipients:
            return {"success": False, "error": "At least one recipient is required"}
        if subject and any(c in subject for c in "\r\n"):
            return {"success": False, "error": "Subject must not contain line breaks"}

        async with aiofiles.open(report_path, encoding="utf-8") as f:
            report_content = await f.read()

        # 기본 제목
        if not subject:
            subject = f"[Malware Analysis Report] {report_id}"

        # 기본 메시지
        if not message:
            ts = self.get_timestamp_data()
            message = f"""안녕하세요,

새로운 악성코드 분석 리포트가 생성되었습니다.

리포트 ID: {report_id}
생성 시간: {ts["datetime_full"]}

상세 내용은 첨부 파일 또는 아래 내용을 확인해주세요.

---

{report_content[:2000]}{"...(truncated)" if len(report_content) > 2000 else ""}

---

이 리포트는 Reversecore_MCP에 의해 자동 생성되었습니다.
"""

        try:
            # 이메일 구성
            msg = MIMEMultipart()
            msg["From"] = self.email_config.username
            msg["To"] = ", ".join(resolved_recipients)
            msg["Subject"] = subject

            msg.attach(MIMEText(message, "plain", "utf-8"))

            # 첨부파일
            if include_attachment:
                attachment = MIMEBase("application", "octet-stream")
                attachment.set_payload(report_content.encode("utf-8"))
                encoders.encode_base64(attachment)
                attachment.add_header(
                    "Content-Disposition", "attachment", filename=f"{report_id}.md"
                )
                msg.attach(attachment)

            # 전송 (Native async SMTP - no thread pool blocking)
            await aiosmtplib.send(
                msg,
                recipients=resolved_recipients,
                hostname=self.email_config.smtp_server,
                port=self.email_config.smtp_port,
                start_tls=self.email_config.use_tls,
                username=(self.email_config.username if self.email_config.username else None),
                password=(self.email_config.password if self.email_config.password else None),
            )

            return {
                "success": True,
                "report_id": report_id,
                "recipients": resolved_recipients,
                "subject": subject,
                "attachment_included": include_attachment,
                "sent_at": self._format_time(datetime.now(timezone.utc)),
            }

        except Exception as e:
            logger.error(f"Failed to send email: {e}")
            return {
                "success": False,
                "error": str(e),
                "report_id": report_id,
                "recipients": resolved_recipients,
            }

    # =========================================================================
    # Helper Methods
    # =========================================================================

    async def _extract_sample_info(self, sample_path: str) -> dict:
        """Extract metadata from sample file"""
        try:
            path = validate_file_path(sample_path, read_only=True)
        except ValidationError:
            return {
                "filename": Path(sample_path).name,
                "error": "File not found or outside allowed directories",
            }

        # Stream file read to prevent memory explosion with large files
        md5_hash = hashlib.md5(usedforsecurity=False)
        sha1_hash = hashlib.sha1(usedforsecurity=False)
        sha256_hash = hashlib.sha256()

        file_size = 0
        first_chunk = b""

        try:
            async with aiofiles.open(path, mode="rb") as f:
                while chunk := await f.read(64 * 1024):  # 64KB chunks
                    if not first_chunk:
                        first_chunk = chunk
                    file_size += len(chunk)
                    md5_hash.update(chunk)
                    sha1_hash.update(chunk)
                    sha256_hash.update(chunk)
            stat = path.stat()
        except OSError as exc:
            return {"filename": path.name, "error": f"File could not be read: {exc.strerror}"}

        info = {
            "filename": path.name,
            "filepath": str(path.absolute()),
            "filesize": file_size,
            "filesize_hr": self._human_readable_size(file_size),
            "md5": md5_hash.hexdigest(),
            "sha1": sha1_hash.hexdigest(),
            "sha256": sha256_hash.hexdigest(),
            "file_created": datetime.fromtimestamp(stat.st_ctime).isoformat(),
            "file_modified": datetime.fromtimestamp(stat.st_mtime).isoformat(),
        }

        # 파일 타입 식별
        info["file_type"] = self._identify_file_type(first_chunk)

        return info

    @staticmethod
    def _identify_file_type(data: bytes) -> str:
        """Identify file type"""
        if len(data) < 4:
            return "Unknown (too small)"

        magic_bytes = {
            b"MZ": "PE Executable (Windows)",
            b"\x7fELF": "ELF Executable (Linux)",
            b"%PDF": "PDF Document",
            b"PK": "ZIP Archive / Office Document",
            b"\xd0\xcf\x11\xe0": "OLE Compound File (Office)",
            b"Rar!": "RAR Archive",
            b"\x1f\x8b": "GZIP Archive",
            b"BZ": "BZIP2 Archive",
            b"\x89PNG": "PNG Image",
            b"\xff\xd8\xff": "JPEG Image",
            b"GIF8": "GIF Image",
            b"<!DO": "HTML Document",
            b"<?xm": "XML Document",
            b"{\n  ": "JSON Document",
            b"#!": "Script (Shell/Python)",
        }

        for magic, file_type in magic_bytes.items():
            if data.startswith(magic):
                return file_type

        # ASCII 텍스트 체크
        try:
            data[:1000].decode("utf-8")
            return "Text/Script File"
        except UnicodeDecodeError:
            pass

        return "Unknown Binary"

    @staticmethod
    def _human_readable_size(size: int | float) -> str:
        """Convert bytes to human-readable format"""
        size_f = float(size)
        for unit in ["B", "KB", "MB", "GB"]:
            if size_f < 1024:
                return f"{size_f:,.1f} {unit}"
            size_f /= 1024
        return f"{size_f:,.1f} TB"

    @staticmethod
    def _get_severity_emoji(severity: str) -> str:
        """Get severity emoji"""
        emojis = {"low": "🟢", "medium": "🟡", "high": "🟠", "critical": "🔴"}
        return emojis.get(severity.lower(), "⚪")

    def _format_iocs_yaml(self, iocs: dict[str, list[str]]) -> str:
        """Format IOCs in YAML format"""
        lines = []
        for ioc_type, values in iocs.items():
            if values:
                lines.append(f"{ioc_type}:")
                for v in values:
                    lines.append(f"  - {v}")
        return "\n".join(lines) if lines else "# No IOCs collected"

    def _format_iocs_markdown(self, iocs: dict[str, list[str]]) -> str:
        """Format IOCs in Markdown format"""
        lines = []
        for ioc_type, values in iocs.items():
            if values:
                lines.append(f"### {ioc_type.title()}")
                for v in values:
                    lines.append(f"- `{v}`")
                lines.append("")
        return "\n".join(lines) if lines else "_No IOCs collected._"

    def _format_mitre_table(self, techniques: list[dict[str, str]]) -> str:
        """Format MITRE techniques as Markdown table"""
        if not techniques:
            return "| - | - | - |"

        lines = []
        for t in techniques:
            lines.append(f"| {t['tactic']} | {t['name']} | `{t['id']}` |")
        return "\n".join(lines)

    def _format_notes(self, notes: list[dict[str, str]]) -> str:
        """Format analysis notes"""
        if not notes:
            return "_No notes recorded._"

        lines = []
        for n in notes:
            ts = n["timestamp"][:19].replace("T", " ")  # ISO to readable
            category = n.get("category", "general")
            category_emoji = {
                "general": "📝",
                "finding": "🔍",
                "warning": "⚠️",
                "important": "❗",
                "behavior": "🎯",
            }.get(category, "📝")
            lines.append(f"- {category_emoji} **[{ts}]** {n['note']}")
        return "\n".join(lines)


# 싱글톤 인스턴스 (기본 경로)
_default_report_tools: ReportTools | None = None
_default_report_tools_lock = threading.Lock()


def get_report_tools(
    template_dir: Path | None = None,
    output_dir: Path | None = None,
    default_timezone: str | None = None,
) -> ReportTools:
    """
    ReportTools 싱글톤 인스턴스 반환

    환경변수 지원:
    - REPORT_DEFAULT_TIMEZONE: 기본 타임존 (default: Asia/Seoul)
    - REPORT_SMTP_SERVER: SMTP 서버 주소
    - REPORT_SMTP_PORT: SMTP 포트 (default: 587)
    - REPORT_SMTP_USERNAME: 이메일 계정
    - REPORT_SMTP_PASSWORD: 이메일 비밀번호
    - REPORT_SMTP_USE_TLS: TLS 사용 여부 (default: true)
    - REPORT_SENDER_NAME: 발신자 이름 (default: Reversecore_MCP)
    - REPORT_QUICK_CONTACTS: 빠른 연락처 (format: name:email:role,...)
    - REPORT_DEFAULT_CLASSIFICATION: 기본 TLP 분류 (default: TLP:AMBER)
    - REPORT_DEFAULT_ANALYST: 기본 분석가 이름
    """
    global _default_report_tools

    if _default_report_tools is None:
        with _default_report_tools_lock:
            if _default_report_tools is None:
                # 환경변수에서 설정 로드
                env_timezone = os.getenv("REPORT_DEFAULT_TIMEZONE", "Asia/Seoul")

                # 이메일 설정 로드
                email_config = EmailConfig.from_env()

                resolved_template_dir = template_dir or default_template_dir()

                # Output directory defaults to workspace reports directory
                from reversecore_mcp.core.security import get_workspace_config

                try:
                    ws_dir = get_workspace_config().workspace
                    resolved_output_dir = output_dir or (ws_dir / "reports")
                except Exception:
                    resolved_output_dir = output_dir or Path("reports")

                # ReportTools 인스턴스 생성
                _default_report_tools = ReportTools(
                    template_dir=resolved_template_dir,
                    output_dir=resolved_output_dir,
                    default_timezone=default_timezone or env_timezone,
                    email_config=email_config,
                )

                # 환경변수에서 빠른 연락처 로드
                env_contacts = load_quick_contacts_from_env()
                _default_report_tools.quick_contacts.update(env_contacts)

                # 로그 출력
                logger.info("📋 ReportTools initialized:")
                logger.info(f"   - Timezone: {_default_report_tools.default_timezone}")
                logger.info(
                    f"   - Email: {'✅ Configured' if _default_report_tools.email_config.is_configured else '❌ Not configured'}"
                )
                logger.info(f"   - Quick contacts: {len(_default_report_tools.quick_contacts)}")

    return _default_report_tools


def reset_report_tools() -> None:
    """ReportTools 싱글톤 인스턴스 리셋 (테스트용)"""
    global _default_report_tools
    _default_report_tools = None
