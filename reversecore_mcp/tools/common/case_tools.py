"""MCP tools for machine-readable analysis case state management across agent sessions.

Provides state persistence, phase tracking (intake -> triage -> hypothesis_generation ->
deep_analysis -> verification -> reporting -> completed), hash-bound sample validation,
active hypotheses, next target priority queues, blockers, and artifact references.
"""

from __future__ import annotations

from typing import Annotated, Any

from pydantic import Field

from reversecore_mcp.core.case_state import (
    AnalysisPhase,
    CaseState,
    HypothesisStatus,
    TargetPriority,
    TargetStatus,
    case_lock,
    get_case_state_manager,
    require_choice,
)
from reversecore_mcp.core.decorators import log_execution
from reversecore_mcp.core.error_handling import handle_tool_errors
from reversecore_mcp.core.exceptions import (
    CaseNotFoundError,
    ValidationError,
)
from reversecore_mcp.core.logging_config import get_logger
from reversecore_mcp.core.next_tool_hints import NextToolHint
from reversecore_mcp.core.result import ToolResult, failure, success

logger = get_logger(__name__)

_FUNCTION_KINDS = frozenset({"function", "diff", "patch"})


def _require_field(operation: dict[str, Any], key: str, label: str) -> str:
    """Return a required text field of a case operation."""
    value = operation.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ValidationError(f"{label} requires a non-empty '{key}'.")
    return value


def _resume_hint(case_id: str, target: dict[str, Any], sample_path: str) -> NextToolHint:
    """Suggest a call that inspects the top target of a resumed case."""
    name = target.get("target", "")
    kind = (target.get("kind") or "function").lower()
    next_step = (target.get("expected_next_step") or "").lower()

    if "taint" in next_step:
        tool = "taint_trace"
        args: dict[str, Any] = {"file_path": sample_path}
    elif kind == "import":
        tool = "analyze_xrefs"
        args = {"file_path": sample_path, "address": name}
    elif kind not in _FUNCTION_KINDS:
        tool = "plan_next_analysis_targets"
        args = {"case_id": case_id}
    elif "disasm" in next_step or "disassem" in next_step:
        tool = "Radare2_disassemble_function"
        args = {"file_path": sample_path, "address": name}
    else:
        tool = "r2_decompile"
        args = {"file_path": sample_path, "function_address": name}

    return {
        "tool": tool,
        "reason": f"Inspect top priority target '{name}': {target.get('reason') or 'deep inspection'}",
        "confidence": "high",
        "suggested_args": args,
        "priority": 1,
    }


# ---------------------------------------------------------------------------
# Tool Implementations
# ---------------------------------------------------------------------------


@log_execution(tool_name="create_case_state")
@handle_tool_errors
async def create_case_state(
    sample_path: Annotated[
        str,
        Field(
            description="Path to target binary or artifact in workspace to bind this case to.",
        ),
    ],
    case_name: Annotated[
        str | None,
        Field(
            default=None,
            description="Optional descriptive case name (e.g. 'lockbit_v3_loader', 'incident_2026_host01').",
        ),
    ] = None,
    initial_phase: Annotated[
        str,
        Field(
            default="intake",
            description="Initial analysis phase: intake, triage, hypothesis_generation, deep_analysis, verification, reporting, completed.",
        ),
    ] = "intake",
    session_id: Annotated[
        str | None,
        Field(
            default=None,
            description="Optional linked memory or reporting session UUID.",
        ),
    ] = None,
    hypotheses: Annotated[
        list[dict[str, Any]] | None,
        Field(
            default=None,
            description="Optional initial hypotheses list (each with title, category, evidence_level, rationale).",
        ),
    ] = None,
    targets: Annotated[
        list[dict[str, Any]] | None,
        Field(
            default=None,
            description="Optional initial inspection targets (each with target, kind, priority, reason, expected_next_step).",
        ),
    ] = None,
) -> ToolResult:
    """Create a persistent machine-readable analysis case bound to sample SHA-256 integrity."""
    for h in hypotheses or []:
        _require_field(h, "title", "Each hypothesis")
    for t in targets or []:
        _require_field(t, "target", "Each target")
        require_choice(t.get("priority", "medium"), TargetPriority, "target priority")

    manager = get_case_state_manager()
    case = await manager.create_case(
        sample_path=sample_path,
        case_name=case_name,
        initial_phase=initial_phase,
        session_id=session_id,
    )

    for h in hypotheses or []:
        case.add_hypothesis(
            title=h["title"],
            category=h.get("category", "general"),
            evidence_level=h.get("evidence_level", "possible"),
            evidence_refs=h.get("evidence_refs"),
            rationale=h.get("rationale", ""),
        )

    for t in targets or []:
        case.add_target(
            target=t["target"],
            kind=t.get("kind", "function"),
            priority=require_choice(t.get("priority", "medium"), TargetPriority, "target priority"),
            reason=t.get("reason", ""),
            evidence_refs=t.get("evidence_refs"),
            expected_next_step=t.get("expected_next_step", ""),
            blockers=t.get("blockers"),
        )

    if hypotheses or targets:
        await manager.save_case(case)

    # Adaptive follow-up hint
    recommended_hints: list[NextToolHint] = [
        {
            "tool": "recommend_analysis_plan",
            "reason": f"Generate a goal-aware execution plan for sample '{case.sample.name}'.",
            "confidence": "high",
            "suggested_args": {"target_file": case.sample.path, "depth": "standard"},
            "priority": 1,
        }
    ]

    return success(
        {
            "case": case.to_summary_dict(),
            "case_id": case.case_id,
            "phase": case.phase,
            "sample_hash": case.sample.sha256,
        },
        hints=recommended_hints,
    )


@log_execution(tool_name="get_case_state")
@handle_tool_errors
async def get_case_state(
    case_id: Annotated[
        str | None,
        Field(
            default=None,
            description="Unique case ID (e.g. 'case_sample.exe_a1b2c3'). Required if sample_path not given.",
        ),
    ] = None,
    sample_path: Annotated[
        str | None,
        Field(
            default=None,
            description="Optional sample path to look up latest case bound to this file's SHA-256.",
        ),
    ] = None,
    full_details: Annotated[
        bool,
        Field(
            default=False,
            description="If True, returns complete history including all steps; if False, returns compact summary.",
        ),
    ] = False,
) -> ToolResult:
    """Retrieve persistent analysis case state by ID or sample path."""
    manager = get_case_state_manager()
    case: CaseState | None = None

    if case_id:
        case = await manager.get_case(case_id)
    elif sample_path:
        from pathlib import Path

        from reversecore_mcp.core.analysis_cache import calculate_file_sha256
        from reversecore_mcp.core.security import validate_file_path

        path_obj: Path | None = None
        try:
            safe_path = validate_file_path(sample_path, read_only=True)
            path_obj = Path(safe_path)
        except ValidationError:
            # Missing or outside the allowed directories: never read it
            pass

        if path_obj and path_obj.exists() and path_obj.is_file():
            sha256 = calculate_file_sha256(path_obj)
            case = await manager.get_case_by_sample_hash(sha256)
    else:
        return failure(
            "INVALID_ARGUMENTS",
            "Either 'case_id' or 'sample_path' must be provided.",
            recovery_hint="Specify a valid case_id or provide sample_path to look up existing cases.",
        )

    if not case:
        identifier = case_id or sample_path or "unknown"
        raise CaseNotFoundError(identifier)

    result_data = case.to_dict() if full_details else case.to_summary_dict()
    return success(
        {
            "case": result_data,
            "case_id": case.case_id,
            "phase": case.phase,
        }
    )


@log_execution(tool_name="update_case_state")
@handle_tool_errors
async def update_case_state(
    case_id: Annotated[
        str,
        Field(description="Unique ID of the analysis case to update."),
    ],
    phase: Annotated[
        str | None,
        Field(
            default=None,
            description="New analysis phase: intake, triage, hypothesis_generation, deep_analysis, verification, reporting, completed.",
        ),
    ] = None,
    force_phase: Annotated[
        bool,
        Field(
            default=False,
            description="If True, allows stepping backward in phase progression or resetting phases.",
        ),
    ] = False,
    add_step: Annotated[
        dict[str, Any] | None,
        Field(
            default=None,
            description="Record a completed operation (step_id, tool_name, summary, output_summary).",
        ),
    ] = None,
    add_hypothesis: Annotated[
        dict[str, Any] | None,
        Field(
            default=None,
            description="Add a new hypothesis (title, category, evidence_level, evidence_refs, rationale).",
        ),
    ] = None,
    update_hypothesis: Annotated[
        dict[str, Any] | None,
        Field(
            default=None,
            description="Update an existing hypothesis (hyp_id, status, evidence_refs, contradictions, rationale, evidence_level).",
        ),
    ] = None,
    add_target: Annotated[
        dict[str, Any] | None,
        Field(
            default=None,
            description="Add or update an inspection target (target, kind, priority, reason, expected_next_step, blockers).",
        ),
    ] = None,
    update_target: Annotated[
        dict[str, Any] | None,
        Field(
            default=None,
            description="Update target status (target_id_or_name, status, reason).",
        ),
    ] = None,
    add_blocker: Annotated[
        dict[str, Any] | None,
        Field(
            default=None,
            description="Add a blocking condition (target, reason, blocked_by, suggested_resolution).",
        ),
    ] = None,
    resolve_blocker: Annotated[
        str | None,
        Field(
            default=None,
            description="Target name to clear blocking status for.",
        ),
    ] = None,
    add_artifact: Annotated[
        dict[str, Any] | None,
        Field(
            default=None,
            description="Attach an artifact reference (name, artifact_type, path, uri, sha256, metadata).",
        ),
    ] = None,
) -> ToolResult:
    """Incrementally update case state, phase, hypotheses, targets, blockers, or artifacts.

    Nothing is saved when any requested operation is invalid.
    """
    manager = get_case_state_manager()
    async with case_lock(case_id):
        case = await manager.get_case(case_id)
        if not case:
            raise CaseNotFoundError(case_id)

        # 1. Phase transition
        if phase:
            case.transition_phase(phase, force=force_phase)

        # 2. Record step
        if add_step:
            case.record_step(
                step_id=add_step.get("step_id", f"step_{len(case.completed_steps) + 1}"),
                tool_name=add_step.get("tool_name", "unknown"),
                summary=add_step.get("summary", ""),
                phase=(
                    require_choice(add_step["phase"], AnalysisPhase, "step phase")
                    if add_step.get("phase")
                    else None
                ),
                output_summary=add_step.get("output_summary"),
            )

        # 3. Add hypothesis
        if add_hypothesis:
            case.add_hypothesis(
                title=add_hypothesis.get("title", "Untitled hypothesis"),
                category=add_hypothesis.get("category", "general"),
                evidence_level=add_hypothesis.get("evidence_level", "possible"),
                evidence_refs=add_hypothesis.get("evidence_refs"),
                rationale=add_hypothesis.get("rationale", ""),
                hyp_id=add_hypothesis.get("hyp_id"),
            )

        # 4. Update hypothesis
        if update_hypothesis:
            hyp_id = _require_field(update_hypothesis, "hyp_id", "update_hypothesis")
            status = update_hypothesis.get("status")
            if status is not None:
                status = require_choice(status, HypothesisStatus, "hypothesis status")
            updated = case.update_hypothesis(
                hyp_id=hyp_id,
                status=status,
                evidence_refs=update_hypothesis.get("evidence_refs"),
                contradictions=update_hypothesis.get("contradictions"),
                rationale=update_hypothesis.get("rationale"),
                evidence_level=update_hypothesis.get("evidence_level"),
            )
            if updated is None:
                raise ValidationError(f"Hypothesis '{hyp_id}' not found in case '{case_id}'.")

        # 5. Add target
        if add_target:
            case.add_target(
                target=_require_field(add_target, "target", "add_target"),
                kind=add_target.get("kind", "function"),
                priority=require_choice(
                    add_target.get("priority", "medium"), TargetPriority, "target priority"
                ),
                reason=add_target.get("reason", ""),
                evidence_refs=add_target.get("evidence_refs"),
                expected_next_step=add_target.get("expected_next_step", ""),
                blockers=add_target.get("blockers"),
                target_id=add_target.get("target_id"),
            )

        # 6. Update target
        if update_target:
            key = "target_id_or_name" if update_target.get("target_id_or_name") else "target"
            target_name = _require_field(update_target, key, "update_target")
            status = require_choice(update_target.get("status"), TargetStatus, "target status")
            if (
                case.update_target_status(
                    target_id_or_name=target_name,
                    status=status,
                    reason=update_target.get("reason"),
                )
                is None
            ):
                raise ValidationError(f"Target '{target_name}' not found in case '{case_id}'.")

        # 7. Add blocker
        if add_blocker:
            case.add_blocker(
                target=_require_field(add_blocker, "target", "add_blocker"),
                reason=add_blocker.get("reason", "Blocked"),
                blocked_by=add_blocker.get("blocked_by"),
                suggested_resolution=add_blocker.get("suggested_resolution", ""),
            )

        # 8. Resolve blocker
        if resolve_blocker:
            known = any(resolve_blocker in (t.id, t.target) for t in case.next_targets)
            if not case.resolve_blocker(resolve_blocker) and not known:
                raise ValidationError(
                    f"No target or blocker '{resolve_blocker}' in case '{case_id}'."
                )

        # 9. Add artifact
        if add_artifact:
            case.add_artifact(
                name=add_artifact.get("name", "artifact"),
                artifact_type=add_artifact.get("artifact_type", "report"),
                path=add_artifact.get("path"),
                uri=add_artifact.get("uri"),
                sha256=add_artifact.get("sha256"),
                metadata=add_artifact.get("metadata"),
            )

        await manager.save_case(case)

    return success(
        {
            "case": case.to_summary_dict(),
            "case_id": case.case_id,
            "phase": case.phase,
        }
    )


@log_execution(tool_name="resume_case_state")
@handle_tool_errors
async def resume_case_state(
    case_id: Annotated[
        str,
        Field(description="Unique ID of the analysis case to resume."),
    ],
    sample_path: Annotated[
        str | None,
        Field(
            default=None,
            description="Optional sample path to verify against case's bound SHA-256.",
        ),
    ] = None,
    verify_hash: Annotated[
        bool,
        Field(
            default=True,
            description="If True, verifies that sample file on disk matches stored SHA-256.",
        ),
    ] = True,
) -> ToolResult:
    """Resume an existing analysis case with hash verification and actionable guidance."""
    manager = get_case_state_manager()
    resume_payload = await manager.resume_case(
        case_id=case_id,
        sample_path=sample_path,
        verify_hash=verify_hash,
    )

    # Generate recommended next tool hints based on top target
    recommended_hints: list[NextToolHint] = []
    top_target = resume_payload.get("top_target")
    if top_target:
        recommended_hints.append(
            _resume_hint(resume_payload["case_id"], top_target, resume_payload["sample"]["path"])
        )

    warnings = []
    if not resume_payload["hash_verified"]:
        warnings.append(
            f"Sample hash was not verified: {resume_payload['hash_verification_note']}."
        )

    return success(
        {
            "resumption": resume_payload,
            "case_id": resume_payload["case_id"],
            "phase": resume_payload["phase"],
        },
        hints=recommended_hints,
        warnings=warnings,
    )


@log_execution(tool_name="list_case_states")
@handle_tool_errors
async def list_case_states(
    phase: Annotated[
        str | None,
        Field(
            default=None,
            description="Optional phase filter (intake, triage, hypothesis_generation, deep_analysis, verification, reporting, completed).",
        ),
    ] = None,
    limit: Annotated[
        int,
        Field(default=50, ge=1, le=200, description="Maximum number of cases to return."),
    ] = 50,
) -> ToolResult:
    """List persistent analysis cases."""
    manager = get_case_state_manager()
    cases = await manager.list_cases(phase=phase, limit=limit)
    return success(
        {
            "cases": cases,
            "total_count": len(cases),
        }
    )
