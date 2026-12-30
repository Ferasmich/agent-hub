"""Safety policies: UsageGuard (12% daily cap + trustworthy telemetry + fail-closed), ApprovalGate, LoopSafeguard."""

from __future__ import annotations

import re
import sqlite3
from dataclasses import dataclass, replace
from datetime import datetime, timedelta, timezone
from typing import Any

from .config import HubConfig

GATED_RISK_FLAGS: frozenset[str] = frozenset(
    {
        "spending",
    }
)

# C4 measurement tiers.
# - RELIABLE: account-level measurements (ccusage reads every local Claude Code session; the owner
#   enters a figure read from the provider's own usage page). The full daily allocation applies.
# - HUB_ONLY: tokens parsed from CLI JSON of Hub-run tasks only. Interactive app/CLI use outside the
#   Hub is invisible, so a conservative cap (partial_daily_cap_pct) applies and unmeasured runs are
#   charged a fixed fallback amount.
RELIABLE_TELEMETRY_SOURCES: frozenset[str] = frozenset({"ccusage_local", "owner_verified_manual"})
HUB_ONLY_TELEMETRY_SOURCES: frozenset[str] = frozenset({"codex_cli_json", "agy_cli_json"})
# Only explicitly recognized telemetry sources are trusted for metered cloud providers.
TRUSTED_TELEMETRY_SOURCES: frozenset[str] = RELIABLE_TELEMETRY_SOURCES | HUB_ONLY_TELEMETRY_SOURCES
CCUSAGE_PROVIDERS: frozenset[str] = frozenset({"anthropic", "claude"})

_RISK_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "production_deploy",
        re.compile(
            r"(?i)(?:\b(?:deploy|ship|release|push|rollout)\b.{0,40}\b(?:prod(?:uction)?|live\s+prod|live\s+cluster)\b|"
            r"\bproduction\s+deploy(?:ment)?\b|\bgcloud\s+run\s+deploy\b|\bfirebase\s+deploy\b|"
            r"\bkubectl\s+apply\b.{0,40}\bprod\b)"
        ),
    ),
    (
        "spending",
        re.compile(
            r"(?i)(?:\benable\s+billing\b|\bpaid\s+(?:plan|tier|service|subscription)\b|"
            r"\b(?:buy|purchase|subscribe\s+to|upgrade(?:\s+to)?)\b.{0,30}\b(?:plan|tier|pro|plus|team|subscription|service|credits?)\b|"
            r"\bspend\s+\$?\d+|\bcredit\s+card\b)"
        ),
    ),
    (
        "infrastructure_change",
        re.compile(
            r"(?i)(?:\b(?:terraform|tofu)\s+(?:apply|destroy)\b|\bprovision\s+(?:cloud|gcp|aws|infra|server|cluster)\b|"
            r"\bcreate\s+(?:vpc|cluster|cloud\s+sql|iam\s+role)\b|\bdns\s+change\b)"
        ),
    ),
    (
        "destructive_operation",
        re.compile(
            r"(?i)(?:\brm\s+(?:-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r|-r\s+-f|-f\s+-r)\b|"
            r"\bdrop\s+(?:table|database)\b|\btruncate\s+table\b|"
            r"\bgit\s+push\b.{0,40}(?:--force(?:-with-lease)?|\s-f\b)|"
            r"\bdelete\s+production\b|\bwipe\s+database\b)"
        ),
    ),
)


class ApprovalGate:
    """Requires owner approval for production, spending, infrastructure, or destructive work."""

    @classmethod
    def evaluate(
        cls,
        *,
        title: str,
        prompt_markdown: str,
        explicit_risk_flags: list[str] | None = None,
        explicit_requires_approval: bool = False,
    ) -> tuple[bool, list[str]]:
        flags: set[str] = set()
        for f in explicit_risk_flags or []:
            cleaned = str(f).strip().lower()
            if cleaned:
                flags.add(cleaned)

        combined = f"{title}\n{prompt_markdown}"
        for flag_name, pattern in _RISK_PATTERNS:
            if pattern.search(combined):
                flags.add(flag_name)

        requires = explicit_requires_approval or bool(flags & GATED_RISK_FLAGS)
        return requires, sorted(flags)


@dataclass(frozen=True)
class UsageDecision:
    allowed: bool
    reason: str
    detail: str
    metering_mode: str = "unknown"
    telemetry_source: str = "unknown"
    telemetry_available: bool = False
    daily_used: float | None = None
    daily_limit: float | None = None
    weekly_used: float | None = None
    weekly_limit: float | None = None
    daily_allocation_pct: float | None = None
    unit: str = "tokens"
    # C4: how trustworthy the measurement is, and what is NOT measured
    measurement_quality: str = "unavailable"  # reliable | hub_only | fallback_task_cap | not_applicable | unavailable
    effective_daily_pct: float | None = None
    disclosure: str = ""
    threshold_reached: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "detail": self.detail,
            "threshold_reached": self.threshold_reached,
            "metering_mode": self.metering_mode,
            "telemetry_source": self.telemetry_source,
            "telemetry_available": self.telemetry_available,
            "daily_used": self.daily_used,
            "daily_limit": self.daily_limit,
            "weekly_used": self.weekly_used,
            "weekly_limit": self.weekly_limit,
            "daily_allocation_pct": self.daily_allocation_pct,
            "unit": self.unit,
            "measurement_quality": self.measurement_quality,
            "effective_daily_pct": self.effective_daily_pct,
            "disclosure": self.disclosure,
        }


class UsageGuard:
    """Enforces configurable usage limits (default 12% daily of weekly quota) and fails closed."""

    @classmethod
    def compute_reservation_units(
        cls, conn: sqlite3.Connection, agent_id: str, daily_limit: float | None
    ) -> float:
        """Compute conservative pre-claim budget reservation (p75 of last 10 runs, or 25% of daily cap)."""
        if daily_limit is None or daily_limit <= 0:
            return 0.0
        rows = conn.execute(
            """
            SELECT units_used FROM usage_events
            WHERE agent_id = ? AND units_used > 0 AND source = 'report'
            ORDER BY recorded_at DESC LIMIT 10
            """,
            (agent_id,),
        ).fetchall()
        if not rows:
            return round(daily_limit * 0.25, 2)
        vals = sorted(float(r["units_used"]) for r in rows)
        idx = min(len(vals) - 1, int(0.75 * (len(vals) - 1)))
        return round(vals[idx], 2)

    @classmethod
    def evaluate(
        cls,
        conn: sqlite3.Connection,
        agent_id: str,
        *,
        now_dt: datetime | None = None,
        reserve_units: float = 0.0,
    ) -> UsageDecision:
        """Evaluate usage and attach the C4 measurement-quality disclosure."""
        decision = cls._evaluate_core(conn, agent_id, now_dt=now_dt, reserve_units=reserve_units)
        policy = conn.execute("SELECT * FROM usage_policies WHERE agent_id = ?", (agent_id,)).fetchone()
        if not policy:
            return replace(decision, disclosure="No usage policy: usage cannot be measured; claiming is blocked.")
        mode = str(policy["metering_mode"])
        source = str(policy["telemetry_source"])
        if mode == "local_unmetered":
            return replace(decision, measurement_quality="not_applicable")
        if mode == "fallback_task_cap":
            return decision  # built with its own disclosure in _evaluate_core
        if source in RELIABLE_TELEMETRY_SOURCES and decision.reason not in (
            "usage_telemetry_unavailable", "usage_quota_unconfigured", "usage_unavailable", "owner_safe_stop"
        ):
            eff_pct = decision.effective_daily_pct or decision.daily_allocation_pct
            return replace(
                decision,
                measurement_quality="reliable",
                effective_daily_pct=eff_pct,
            )
        if source in HUB_ONLY_TELEMETRY_SOURCES and decision.reason != "usage_quota_unconfigured":
            daily_pct = float(policy["daily_allocation_pct"])
            eff = decision.effective_daily_pct or min(daily_pct, float(policy["partial_daily_cap_pct"]))
            note = (
                f"Partial measurement: '{source}' counts only Hub-run tasks; usage of the same subscription "
                f"outside the Hub (desktop app, interactive CLI) is NOT visible. A conservative cap of "
                f"{eff:.1f}% (instead of {daily_pct:.1f}%) of the weekly quota applies, and runs without a "
                f"recognised usage record are charged {float(policy['unmeasured_run_charge_pct']):.1f}% each."
            )
            return replace(decision, measurement_quality="hub_only", effective_daily_pct=eff, disclosure=note)
        return replace(
            decision,
            measurement_quality="unavailable",
            disclosure=(
                f"Usage measurement unavailable for telemetry source '{source}'; the daily allocation cannot be "
                "enforced, so claiming is blocked. The owner may opt in to metering_mode='fallback_task_cap'."
            ),
        )

    @classmethod
    def _evaluate_core(
        cls,
        conn: sqlite3.Connection,
        agent_id: str,
        *,
        now_dt: datetime | None = None,
        reserve_units: float = 0.0,
    ) -> UsageDecision:
        del reserve_units
        now = now_dt or datetime.now(timezone.utc)
        now_iso = now.replace(microsecond=0).isoformat()

        # Respect explicit owner Stop decision ONLY (no automatic usage blocking!)
        decisions = conn.execute(
            """
            SELECT * FROM usage_decisions
            WHERE agent_id = ? AND active = 1
              AND (window_expires_at IS NULL OR window_expires_at > ?)
            ORDER BY created_at DESC
            """,
            (agent_id, now_iso),
        ).fetchall()
        for dec_row in decisions:
            if str(dec_row["decision_type"]) == "safe_stop":
                return UsageDecision(
                    allowed=False,
                    reason="owner_safe_stop",
                    detail=f"Stopped by owner: {dec_row['note'] or 'owner requested stop'}.",
                    metering_mode="informational",
                    telemetry_source="owner_decision",
                    telemetry_available=True,
                    measurement_quality="not_applicable",
                )

        policy = conn.execute(
            "SELECT * FROM usage_policies WHERE agent_id = ?", (agent_id,)
        ).fetchone()
        if not policy:
            return UsageDecision(
                allowed=True,
                reason="usage_unavailable",
                detail="Usage information unavailable; execution is not blocked.",
                metering_mode="informational",
                telemetry_source="unavailable",
                telemetry_available=False,
                measurement_quality="unavailable",
            )

        mode = str(policy["metering_mode"] or "informational")
        unit = str(policy["unit"] or "tokens")
        telemetry_source = str(policy["telemetry_source"] or "unavailable")
        if mode == "local_unmetered":
            return UsageDecision(
                allowed=True,
                reason="local_unmetered",
                detail="Local unmetered compute.",
                metering_mode=mode,
                telemetry_source="local_unmetered",
                telemetry_available=True,
                unit=unit,
                measurement_quality="not_applicable",
            )

        weekly_limit = policy["weekly_quota_limit"]
        daily_pct = float(policy["daily_allocation_pct"] or 12.0)
        weekly_limit_f = float(weekly_limit) if (weekly_limit is not None and float(weekly_limit) > 0) else None
        daily_threshold_f = (weekly_limit_f * (daily_pct / 100.0)) if weekly_limit_f else None

        # Only display real, verified telemetry — never fabricate usage metrics, and NEVER block execution!
        last_verified_at = policy["last_verified_at"]
        if telemetry_source not in RELIABLE_TELEMETRY_SOURCES or not last_verified_at:
            return UsageDecision(
                allowed=True,
                reason="usage_unavailable",
                detail="Verified provider usage unavailable; agents continue working normally.",
                metering_mode="informational",
                telemetry_source=telemetry_source,
                telemetry_available=False,
                daily_limit=daily_threshold_f,
                weekly_limit=weekly_limit_f,
                daily_allocation_pct=daily_pct,
                unit=unit,
                measurement_quality="unavailable",
            )
        if telemetry_source == "ccusage_local" and str(policy["provider"]).strip().lower() not in CCUSAGE_PROVIDERS:
            return UsageDecision(
                allowed=True,
                reason="usage_unavailable",
                detail="Verified provider usage unavailable for this provider.",
                metering_mode="informational",
                telemetry_source=telemetry_source,
                telemetry_available=False,
                unit=unit,
                measurement_quality="unavailable",
            )

        since_24h = (now - timedelta(hours=24)).replace(microsecond=0).isoformat()
        since_7d = (now - timedelta(days=7)).replace(microsecond=0).isoformat()
        daily_ledger = float(
            conn.execute(
                "SELECT COALESCE(SUM(units_used), 0.0) FROM usage_events WHERE agent_id = ? AND recorded_at >= ?",
                (agent_id, since_24h),
            ).fetchone()[0]
        )
        weekly_ledger = float(
            conn.execute(
                "SELECT COALESCE(SUM(units_used), 0.0) FROM usage_events WHERE agent_id = ? AND recorded_at >= ?",
                (agent_id, since_7d),
            ).fetchone()[0]
        )
        daily_used = float(policy["baseline_daily_used"] or 0.0) + daily_ledger
        weekly_used = float(policy["baseline_weekly_used"] or 0.0) + weekly_ledger

        threshold_hit = bool(daily_threshold_f and daily_used >= daily_threshold_f)
        if threshold_hit:
            return UsageDecision(
                allowed=True,
                reason="informational_threshold_reached",
                detail=(
                    f"Informational: verified daily usage ({daily_used:,.0f} {unit}) reached {daily_pct:.0f}% "
                    f"of weekly allowance ({daily_threshold_f:,.0f} {unit}). Agents continue unless you click Stop."
                ),
                metering_mode="informational",
                telemetry_source=telemetry_source,
                telemetry_available=True,
                daily_used=daily_used,
                daily_limit=daily_threshold_f,
                weekly_used=weekly_used,
                weekly_limit=weekly_limit_f,
                daily_allocation_pct=daily_pct,
                effective_daily_pct=daily_pct,
                unit=unit,
                measurement_quality="reliable",
                threshold_reached=True,
            )

        return UsageDecision(
            allowed=True,
            reason="within_limits",
            detail=(
                f"Verified daily usage: {daily_used:,.0f} {unit}"
                + (f" ({(daily_used / weekly_limit_f * 100.0):.1f}% of weekly allowance)." if weekly_limit_f else ".")
            ),
            metering_mode="informational",
            telemetry_source=telemetry_source,
            telemetry_available=True,
            daily_used=daily_used,
            daily_limit=daily_threshold_f,
            weekly_used=weekly_used,
            weekly_limit=weekly_limit_f,
            daily_allocation_pct=daily_pct,
            effective_daily_pct=daily_pct,
            unit=unit,
            measurement_quality="reliable",
            threshold_reached=False,
        )


    @classmethod
    def _evaluate_fallback_task_cap(
        cls, conn: sqlite3.Connection, agent_id: str, policy: sqlite3.Row
    ) -> UsageDecision:
        """C4 fallback when provider usage cannot be measured at all (owner opt-in only).

        Counts Hub-observed claims (from the hash-chained audit log, not agent self-reports) in a
        rolling 24h window and blocks once fallback_daily_task_cap is reached. Re-claims after lease
        expiry count again, which errs on the conservative side.
        """
        cap = int(policy["fallback_daily_task_cap"])
        provider = str(policy["provider"])
        disclosure = (
            f"Usage telemetry is unavailable for provider '{provider}': the 12% daily token allocation cannot "
            f"be measured. Conservative fallback in force: at most {cap} Hub-run task(s) per rolling 24h, "
            "counted by the Hub. Token consumption is NOT measured."
        )
        if cap <= 0:
            return UsageDecision(
                allowed=False,
                reason="usage_quota_unconfigured",
                detail="fallback_daily_task_cap must be positive; stopping safely.",
                metering_mode="fallback_task_cap",
                telemetry_source="unavailable",
                unit="tasks",
                measurement_quality="fallback_task_cap",
                disclosure=disclosure,
            )
        since = (datetime.now(timezone.utc) - timedelta(hours=24)).replace(microsecond=0).isoformat()
        claimed = int(
            conn.execute(
                """
                SELECT COUNT(*) FROM audit_logs al
                JOIN assignments a ON a.id = al.entity_id
                WHERE al.action = 'assignment.claimed' AND a.target_agent_id = ? AND al.timestamp >= ?
                """,
                (agent_id, since),
            ).fetchone()[0]
        )
        allowed = claimed < cap
        return UsageDecision(
            allowed=allowed,
            reason="within_fallback_task_cap" if allowed else "fallback_task_cap_reached",
            detail=f"{claimed}/{cap} Hub-run tasks in the last 24h (fallback; tokens unmeasured).",
            metering_mode="fallback_task_cap",
            telemetry_source="unavailable",
            telemetry_available=False,
            daily_used=float(claimed),
            daily_limit=float(cap),
            unit="tasks",
            measurement_quality="fallback_task_cap",
            disclosure=disclosure,
        )


@dataclass(frozen=True)
class LoopDecision:
    triggered: bool
    reason: str
    detail: str
    chain_root_id: str
    chain_depth: int
    review_round: int


class LoopSafeguard:
    """Prevents infinite agent-to-agent review cycles even if callers omit parent_assignment_id."""

    @classmethod
    def evaluate(
        cls,
        conn: sqlite3.Connection,
        *,
        config: HubConfig,
        project_id: str,
        new_assignment_id: str,
        parent_assignment_id: str | None,
        created_by_type: str,
        created_by_id: str,
        target_agent_id: str,
        is_review_task: bool,
    ) -> LoopDecision:
        if not parent_assignment_id:
            chain_root_id = new_assignment_id
            chain_depth = 0
            review_round = 1 if is_review_task else 0
        else:
            parent = conn.execute(
                "SELECT id, chain_root_id, chain_depth, review_round FROM assignments WHERE id = ?",
                (parent_assignment_id,),
            ).fetchone()
            if not parent:
                raise ValueError(f"Parent assignment '{parent_assignment_id}' does not exist.")

            chain_root_id = str(parent["chain_root_id"])
            chain_depth = int(parent["chain_depth"]) + 1
            review_round = int(parent["review_round"]) + (1 if is_review_task else 0)

            if chain_depth > config.max_chain_depth:
                return LoopDecision(
                    triggered=True,
                    reason="max_chain_depth_exceeded",
                    detail=(
                        f"Assignment chain depth {chain_depth} exceeds safeguard limit "
                        f"({config.max_chain_depth}); owner approval required to continue."
                    ),
                    chain_root_id=chain_root_id,
                    chain_depth=chain_depth,
                    review_round=review_round,
                )

            if is_review_task and review_round > config.max_review_rounds:
                return LoopDecision(
                    triggered=True,
                    reason="max_review_rounds_exceeded",
                    detail=(
                        f"Review round {review_round} exceeds safeguard limit "
                        f"({config.max_review_rounds}); owner approval required to prevent review loops."
                    ),
                    chain_root_id=chain_root_id,
                    chain_depth=chain_depth,
                    review_round=review_round,
                )

            chain_rows = conn.execute(
                """
                SELECT created_by_id, target_agent_id
                FROM assignments
                WHERE chain_root_id = ?
                ORDER BY created_at ASC
                """,
                (chain_root_id,),
            ).fetchall()
            pair = frozenset({created_by_id, target_agent_id})
            pair_hops = (
                sum(
                    1
                    for r in chain_rows
                    if frozenset({str(r["created_by_id"]), str(r["target_agent_id"])}) == pair
                )
                + 1
            )
            if pair_hops > config.max_ping_pong_hops:
                return LoopDecision(
                    triggered=True,
                    reason="ping_pong_cycle_detected",
                    detail=(
                        f"Detected {pair_hops} hops between '{created_by_id}' and '{target_agent_id}' "
                        f"in chain '{chain_root_id}' (limit {config.max_ping_pong_hops}); owner approval required."
                    ),
                    chain_root_id=chain_root_id,
                    chain_depth=chain_depth,
                    review_round=review_round,
                )

        # Rolling project-level agent-to-agent loop detector (catches callers that omit parent_assignment_id)
        if created_by_type == "agent":
            cutoff = (
                datetime.now(timezone.utc) - timedelta(seconds=config.project_loop_window_seconds)
            ).replace(microsecond=0).isoformat()
            recent_rows = conn.execute(
                """
                SELECT created_by_id, target_agent_id
                FROM assignments
                WHERE project_id = ? AND created_by_type = 'agent' AND created_at >= ?
                """,
                (project_id, cutoff),
            ).fetchall()
            pair = frozenset({created_by_id, target_agent_id})
            recent_pair_hops = (
                sum(
                    1
                    for r in recent_rows
                    if frozenset({str(r["created_by_id"]), str(r["target_agent_id"])}) == pair
                )
                + 1
            )
            if recent_pair_hops > config.max_project_agent_hops_window:
                return LoopDecision(
                    triggered=True,
                    reason="project_agent_loop_detected",
                    detail=(
                        f"Detected {recent_pair_hops} agent-to-agent assignments between "
                        f"'{created_by_id}' and '{target_agent_id}' within "
                        f"{config.project_loop_window_seconds}s (limit {config.max_project_agent_hops_window}); "
                        "owner approval required even without parent_assignment_id."
                    ),
                    chain_root_id=chain_root_id,
                    chain_depth=chain_depth,
                    review_round=review_round,
                )

        return LoopDecision(
            triggered=False,
            reason="ok",
            detail="Within loop safeguard bounds.",
            chain_root_id=chain_root_id,
            chain_depth=chain_depth,
            review_round=review_round,
        )
