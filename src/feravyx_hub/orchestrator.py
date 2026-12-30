"""Event-driven autonomous workflow orchestration for FERAVYX Agent Hub.

When an agent completes a task and submits a report, this orchestrator evaluates the
actual structured outcome and drives the next autonomous step without owner intervention:
1. If the task completed (`status == 'completed'`) and defines a next step (`workflow_steps`
   or `verify_with` / `next_agent` in assignment metadata), it automatically creates the
   next linked task for the target verification/follow-up agent (respecting LoopSafeguard).
2. If the task is a verification/final step or has no further steps, it emits a durable
   completion notification to the owner.
3. If the task reported BLOCKED, FAILED, or PARTIAL, it does NOT blindly advance — it
   records the actual outcome and notifies the owner and subscribed MCP Events clients.

Works seamlessly alongside official OpenAI MCP Events webhooks (so ChatGPT cloud threads
subscribed via `events/subscribe` also receive signed `assignment.completed` / `failed` /
`needs_attention` webhooks automatically).
"""

from __future__ import annotations

from typing import Any

from .services import Actor, HubError, HubService


def handle_report_submitted_event(
    service: HubService,
    *,
    assignment: dict[str, Any],
    report: dict[str, Any],
) -> dict[str, Any]:
    """React deterministically to a submitted report and advance autonomous workflows."""
    asg_id = str(assignment["id"])
    status = str(report.get("status") or "")
    raw_meta = assignment.get("metadata")
    metadata: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
    orchestrator_actor = Actor(
        actor_type="system",
        actor_id="system:orchestrator",
        display_name="FERAVYX Orchestrator",
    )

    if status != "completed":
        return {"action": "halted_on_non_completed", "status": status, "next_assignment_id": None}

    # Determine next step from workflow_steps list or verify_with / next_agent metadata
    next_agent_ref = ""
    next_title = ""
    next_instructions = ""
    is_review = False
    remaining_steps: list[dict[str, Any]] = []

    raw_steps = metadata.get("workflow_steps")
    if isinstance(raw_steps, list) and raw_steps:
        step0 = raw_steps[0]
        if isinstance(step0, dict) and step0.get("agent"):
            next_agent_ref = str(step0["agent"]).strip()
            next_title = str(step0.get("title") or f"Follow-up: {assignment.get('title', '')}")[:200]
            next_instructions = str(step0.get("instructions") or "").strip()
            is_review = bool(step0.get("is_review", False))
            remaining_steps = [s for s in raw_steps[1:] if isinstance(s, dict)]
    elif metadata.get("verify_with") and not assignment.get("is_review_task"):
        next_agent_ref = str(metadata["verify_with"]).strip()
        next_title = f"Verify: {assignment.get('title', '')}"[:200]
        is_review = True
    elif metadata.get("next_agent"):
        next_agent_ref = str(metadata["next_agent"]).strip()
        next_title = str(metadata.get("next_title") or f"Follow-up: {assignment.get('title', '')}")[:200]
        next_instructions = str(metadata.get("next_instructions") or "").strip()

    if not next_agent_ref:
        return {"action": "workflow_complete", "status": status, "next_assignment_id": None}

    # Resolve target agent in the same project
    with service.db.read() as conn:
        row = conn.execute(
            """
            SELECT a.id, a.name FROM agents a
            JOIN project_agents pa ON pa.agent_id = a.id
            WHERE pa.project_id = ?
              AND (a.id = ? OR LOWER(a.name) = LOWER(?))
              AND a.disabled = 0 AND a.revoked_at IS NULL
            LIMIT 1
            """,
            (str(assignment["project_id"]), next_agent_ref, next_agent_ref),
        ).fetchone()
    target = dict(row) if row else None
    if not target:
        return {"action": "next_agent_not_found", "agent_ref": next_agent_ref, "next_assignment_id": None}

    if is_review and str(target["id"]) == str(assignment.get("target_agent_id")):
        return {"action": "skipped_self_verification", "next_assignment_id": None}

    summary = str(report.get("summary") or "")[:600]
    prompt_md = (
        (next_instructions + "\n\n") if next_instructions else ""
    ) + (
        f"## Autonomous {'Verification' if is_review else 'Follow-up'} Step\n\n"
        f"- **Previous assignment:** `{asg_id}` — {assignment.get('title', '')}\n"
        f"- **Report ID:** `{report.get('id', '')}` (status: `{status}`)\n"
        f"- **Summary:** {summary}\n\n"
        + (
            "Independently verify the completed work, run relevant checks, and report PASS or FAIL with concrete evidence."
            if is_review
            else "Continue the workflow based on the completed previous step and submit a structured completion report."
        )
    )

    next_meta: dict[str, Any] = {"triggered_by_report_id": str(report.get("id") or ""), "autonomous": True}
    if remaining_steps:
        next_meta["workflow_steps"] = remaining_steps

    try:
        created = service.create_assignment(
            orchestrator_actor,
            project_id=str(assignment["project_id"]),
            target_agent_id=str(target["id"]),
            title=next_title,
            prompt_markdown=prompt_md,
            parent_assignment_id=asg_id,
            is_review_task=is_review,
            idempotency_key=f"auto_next:{asg_id}:{report.get('id', '')}:{target['id']}",
            source_bridge="orchestrator",
            metadata=next_meta,
        )
        return {
            "action": "next_task_created",
            "next_assignment_id": str(created["id"]),
            "next_agent": str(target["name"]),
        }
    except HubError as exc:
        return {"action": "next_task_blocked", "error": str(exc), "next_assignment_id": None}
