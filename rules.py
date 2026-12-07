"""Rule evaluation, force_escalate_regex, fail-safe handling, and alert formatting."""

from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Optional, Sequence

from .decision import DecisionClient, DecisionResult, build_decision_prompt
from .store import CortexStore, RuleRecord

ACTION_PRIORITY = {"discard": 0, "log": 1, "escalate": 2}
TRIAGE_CHOICES = ("discard", "log", "escalate")
VALID_SEVERITIES = ("low", "medium", "high")
VALID_DEDUP_MODES = ("digest", "numeric_delta")
VALID_ESCALATION_MODES = ("notify", "silent", "investigate_silent")
DEFAULT_DEDUP_IGNORE_FIELDS = ("ts", "timestamp", "time")


@dataclass(frozen=True)
class CortexEvent:
    source: str
    payload: Any
    ts: float = field(default_factory=time.time)
    metadata: dict[str, Any] = field(default_factory=dict)

    def as_text(self) -> str:
        if isinstance(self.payload, str):
            return self.payload
        try:
            return json.dumps(self.payload, ensure_ascii=False, sort_keys=True)
        except (TypeError, ValueError):
            return str(self.payload)


@dataclass(frozen=True)
class RuleEvaluation:
    rule_id: str
    rule_name: str
    severity: str
    action: str
    via: str  # "force_escalate_regex" | "system1" | "fail_safe" | "cooldown_suppressed" | "dedup_suppressed"
    latency_ms: float = 0.0
    error: Optional[str] = None
    auto_investigate: bool = False
    escalation_mode: str = "notify"
    suppressed_count: int = 0


@dataclass(frozen=True)
class TriageOutcome:
    action: str
    source: str
    ts: float
    excerpt: str
    winning_rule_id: Optional[str]
    winning_rule_name: str
    severity: str
    via: str
    auto_investigate: bool
    evaluations: list[RuleEvaluation]
    escalation_mode: str = "notify"
    suppressed_count: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "action": self.action,
            "source": self.source,
            "ts": self.ts,
            "excerpt": self.excerpt,
            "winning_rule_id": self.winning_rule_id,
            "winning_rule_name": self.winning_rule_name,
            "severity": self.severity,
            "via": self.via,
            "auto_investigate": self.auto_investigate,
            "escalation_mode": self.escalation_mode,
            "suppressed_count": self.suppressed_count,
            "evaluations": [
                {
                    "rule_id": e.rule_id,
                    "rule_name": e.rule_name,
                    "severity": e.severity,
                    "action": e.action,
                    "via": e.via,
                    "latency_ms": round(e.latency_ms, 2),
                    "error": e.error,
                    "suppressed_count": e.suppressed_count,
                }
                for e in self.evaluations
            ],
        }


def validate_rule_payload(rule: dict[str, Any]) -> dict[str, Any]:
    """Validate and normalize a rule dict from tool arguments."""
    if not isinstance(rule, dict):
        raise ValueError("rule must be an object")
    name = str(rule.get("name") or "").strip()
    source = str(rule.get("source") or "").strip()
    condition = str(rule.get("condition") or "").strip()
    if not name:
        raise ValueError("rule.name is required")
    if not source:
        raise ValueError("rule.source is required")
    if not condition:
        raise ValueError("rule.condition is required")
    severity = str(rule.get("severity") or "medium").strip().lower()
    if severity not in VALID_SEVERITIES:
        raise ValueError(f"rule.severity must be one of {VALID_SEVERITIES}")
    cooldown_seconds = max(0, int(rule.get("cooldown_seconds", 300)))
    force_regex = rule.get("force_escalate_regex")
    if force_regex is not None:
        force_regex = str(force_regex)
        if force_regex:
            try:
                re.compile(force_regex)
            except re.error as exc:
                raise ValueError(f"invalid force_escalate_regex: {exc}") from exc
        else:
            force_regex = None
    dedup_window_seconds = max(0, int(rule.get("dedup_window_seconds", 0)))
    dedup_mode = str(rule.get("dedup_mode") or "digest").strip().lower()
    if dedup_mode not in VALID_DEDUP_MODES:
        raise ValueError(f"rule.dedup_mode must be one of {VALID_DEDUP_MODES}")
    dedup_field_raw = rule.get("dedup_field")
    dedup_field = str(dedup_field_raw).strip() if dedup_field_raw else None
    if dedup_mode == "numeric_delta" and dedup_window_seconds > 0 and not dedup_field:
        raise ValueError("rule.dedup_field is required when dedup_mode is 'numeric_delta'")
    dedup_delta = max(0.0, float(rule.get("dedup_delta", 0.0)))
    dedup_key_raw = rule.get("dedup_key_field")
    dedup_key_field = str(dedup_key_raw).strip() if dedup_key_raw else None
    ignore_raw = rule.get("dedup_ignore_fields")
    if ignore_raw is None:
        dedup_ignore_fields = []
    elif isinstance(ignore_raw, list):
        dedup_ignore_fields = [str(x).strip() for x in ignore_raw if str(x).strip()]
    else:
        raise ValueError("rule.dedup_ignore_fields must be a list of field names")
    escalation_mode = str(rule.get("escalation_mode") or "notify").strip().lower()
    if escalation_mode not in VALID_ESCALATION_MODES:
        raise ValueError(f"rule.escalation_mode must be one of {VALID_ESCALATION_MODES}")
    return {
        "rule_id": rule.get("id") or rule.get("rule_id"),
        "name": name,
        "source": source,
        "condition": condition,
        "severity": severity,
        "cooldown_seconds": cooldown_seconds,
        "force_escalate_regex": force_regex,
        "auto_investigate": bool(rule.get("auto_investigate", False)),
        "enabled": bool(rule.get("enabled", True)),
        "dedup_window_seconds": dedup_window_seconds,
        "dedup_mode": dedup_mode,
        "dedup_field": dedup_field,
        "dedup_delta": dedup_delta,
        "dedup_key_field": dedup_key_field,
        "dedup_ignore_fields": dedup_ignore_fields,
        "dedup_bypass_force_regex": bool(rule.get("dedup_bypass_force_regex", True)),
        "escalation_mode": escalation_mode,
    }


def extract_dotted_field(payload: Any, dotted_path: Optional[str]) -> Any:
    if not dotted_path:
        return None
    cur = payload
    if isinstance(cur, str):
        try:
            cur = json.loads(cur)
        except ValueError:
            return None
    for part in dotted_path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


def extract_numeric_value(payload: Any, dotted_path: Optional[str]) -> Optional[float]:
    val = extract_dotted_field(payload, dotted_path)
    if val is None or isinstance(val, bool):
        return None
    try:
        return float(val)
    except (TypeError, ValueError):
        return None


def _strip_ignored(obj: Any, ignore_set: set[str]) -> Any:
    if isinstance(obj, dict):
        return {k: _strip_ignored(v, ignore_set) for k, v in obj.items() if k not in ignore_set}
    if isinstance(obj, list):
        return [_strip_ignored(item, ignore_set) for item in obj]
    return obj


def compute_canonical_digest(payload: Any, ignore_fields: Sequence[str] = ()) -> str:
    ignore_set = set(DEFAULT_DEDUP_IGNORE_FIELDS) | {str(f) for f in ignore_fields if f}
    data = payload
    if isinstance(data, str):
        stripped = data.strip()
        if stripped.startswith(("{", "[")):
            try:
                data = json.loads(stripped)
            except ValueError:
                pass
    if isinstance(data, (dict, list)):
        cleaned = _strip_ignored(data, ignore_set)
        canonical = json.dumps(cleaned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    else:
        canonical = str(data)
    return hashlib.sha256(canonical.encode("utf-8", errors="replace")).hexdigest()


def _fail_safe_default(rule: RuleRecord) -> str:
    return "escalate" if rule.severity == "high" else "log"


def _matches_force_escalate(rule: RuleRecord, text: str) -> bool:
    if not rule.force_escalate_regex:
        return False
    try:
        return bool(re.search(rule.force_escalate_regex, text))
    except re.error:
        return False


def _combine_evaluations(event: CortexEvent, evals: list[RuleEvaluation]) -> TriageOutcome:
    excerpt = event.as_text()[:1500]
    if not evals:
        return TriageOutcome(
            action="discard",
            source=event.source,
            ts=event.ts,
            excerpt=excerpt,
            winning_rule_id=None,
            winning_rule_name="none",
            severity="low",
            via="no_matching_rule",
            auto_investigate=False,
            evaluations=[],
        )
    winner = max(evals, key=lambda e: ACTION_PRIORITY.get(e.action, 0))
    return TriageOutcome(
        action=winner.action,
        source=event.source,
        ts=event.ts,
        excerpt=excerpt,
        winning_rule_id=winner.rule_id,
        winning_rule_name=winner.rule_name,
        severity=winner.severity,
        via=winner.via,
        auto_investigate=any(e.auto_investigate for e in evals if e.action == "escalate"),
        evaluations=evals,
        escalation_mode=winner.escalation_mode,
        suppressed_count=winner.suppressed_count,
    )


def _apply_rule_escalation_dedup(
    *,
    rule: RuleRecord,
    event: CortexEvent,
    store: CortexStore,
    evaluation: RuleEvaluation,
    dry_run: bool,
) -> RuleEvaluation:
    if evaluation.action != "escalate" or dry_run or rule.dedup_window_seconds <= 0:
        return evaluation
    if evaluation.via == "force_escalate_regex" and rule.dedup_bypass_force_regex:
        return evaluation

    digest = compute_canonical_digest(event.payload, rule.dedup_ignore_fields)
    numeric_val = extract_numeric_value(event.payload, rule.dedup_field)
    entity_raw = extract_dotted_field(event.payload, rule.dedup_key_field)
    entity_key = "" if entity_raw is None else str(entity_raw)

    should_escalate, sup_count = store.check_and_record_escalation_dedup(
        rule=rule,
        source=event.source,
        digest=digest,
        numeric_value=numeric_val,
        entity_key=entity_key,
        now=event.ts,
    )
    if should_escalate:
        return evaluation
    store.increment_metric("dedup_suppressed", 1)
    return RuleEvaluation(
        rule_id=evaluation.rule_id,
        rule_name=evaluation.rule_name,
        severity=evaluation.severity,
        action="log",
        via="dedup_suppressed",
        latency_ms=evaluation.latency_ms,
        error=evaluation.error,
        auto_investigate=False,
        escalation_mode=rule.escalation_mode,
        suppressed_count=sup_count,
    )


async def evaluate_event(
    event: CortexEvent,
    store: CortexStore,
    decision_client: DecisionClient,
    *,
    dry_run: bool = False,
) -> TriageOutcome:
    rules = store.list_rules(source=event.source, enabled_only=True)
    if not rules:
        return _combine_evaluations(event, [])

    text = event.as_text()
    evals: list[RuleEvaluation] = []
    for rule in rules:
        if _matches_force_escalate(rule, text):
            ev_obj = RuleEvaluation(
                rule_id=rule.id,
                rule_name=rule.name,
                severity=rule.severity,
                action="escalate",
                via="force_escalate_regex",
                auto_investigate=rule.auto_investigate,
                escalation_mode=rule.escalation_mode,
            )
            evals.append(
                _apply_rule_escalation_dedup(
                    rule=rule, event=event, store=store, evaluation=ev_obj, dry_run=dry_run
                )
            )
            continue

        if not dry_run and store.is_in_cooldown(
            rule.id, event.source, rule.cooldown_seconds, now=event.ts
        ):
            evals.append(
                RuleEvaluation(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    action="discard",
                    via="cooldown_suppressed",
                )
            )
            continue

        default_action = _fail_safe_default(rule)
        prompt = build_decision_prompt(
            rule_name=rule.name,
            condition=rule.condition,
            source=event.source,
            payload_text=text,
            choices=TRIAGE_CHOICES,
        )
        res: DecisionResult = await decision_client.decide(
            prompt,
            TRIAGE_CHOICES,
            default=default_action,
            state=f"Source: {event.source}\n<event_data>\n{text[:4000]}\n</event_data>",
            instructions=f"Rule '{rule.name}': {rule.condition}",
        )
        if not dry_run and not res.fallback_used and res.choice in ("log", "escalate") and rule.cooldown_seconds > 0:
            store.touch_cooldown(rule.id, event.source, now=event.ts)

        ev_obj = RuleEvaluation(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            action=res.choice,
            via="fail_safe" if res.fallback_used else "system1",
            latency_ms=res.latency_ms,
            error=res.error,
            auto_investigate=rule.auto_investigate,
            escalation_mode=rule.escalation_mode,
        )
        evals.append(
            _apply_rule_escalation_dedup(
                rule=rule, event=event, store=store, evaluation=ev_obj, dry_run=dry_run
            )
        )

    return _combine_evaluations(event, evals)


def evaluate_event_sync(
    event: CortexEvent,
    store: CortexStore,
    decision_client: DecisionClient,
    *,
    dry_run: bool = True,
) -> TriageOutcome:
    """Synchronous evaluation path used by cortex_test_event."""
    rules = store.list_rules(source=event.source, enabled_only=True)
    if not rules:
        return _combine_evaluations(event, [])

    text = event.as_text()
    evals: list[RuleEvaluation] = []
    for rule in rules:
        if _matches_force_escalate(rule, text):
            ev_obj = RuleEvaluation(
                rule_id=rule.id,
                rule_name=rule.name,
                severity=rule.severity,
                action="escalate",
                via="force_escalate_regex",
                auto_investigate=rule.auto_investigate,
                escalation_mode=rule.escalation_mode,
            )
            evals.append(
                _apply_rule_escalation_dedup(
                    rule=rule, event=event, store=store, evaluation=ev_obj, dry_run=dry_run
                )
            )
            continue

        if not dry_run and store.is_in_cooldown(
            rule.id, event.source, rule.cooldown_seconds, now=event.ts
        ):
            evals.append(
                RuleEvaluation(
                    rule_id=rule.id,
                    rule_name=rule.name,
                    severity=rule.severity,
                    action="discard",
                    via="cooldown_suppressed",
                )
            )
            continue

        default_action = _fail_safe_default(rule)
        prompt = build_decision_prompt(
            rule_name=rule.name,
            condition=rule.condition,
            source=event.source,
            payload_text=text,
            choices=TRIAGE_CHOICES,
        )
        res: DecisionResult = decision_client.decide_sync(
            prompt,
            TRIAGE_CHOICES,
            default=default_action,
            state=f"Source: {event.source}\n<event_data>\n{text[:4000]}\n</event_data>",
            instructions=f"Rule '{rule.name}': {rule.condition}",
        )
        if not dry_run and not res.fallback_used and res.choice in ("log", "escalate") and rule.cooldown_seconds > 0:
            store.touch_cooldown(rule.id, event.source, now=event.ts)

        ev_obj = RuleEvaluation(
            rule_id=rule.id,
            rule_name=rule.name,
            severity=rule.severity,
            action=res.choice,
            via="fail_safe" if res.fallback_used else "system1",
            latency_ms=res.latency_ms,
            error=res.error,
            auto_investigate=rule.auto_investigate,
            escalation_mode=rule.escalation_mode,
        )
        evals.append(
            _apply_rule_escalation_dedup(
                rule=rule, event=event, store=store, evaluation=ev_obj, dry_run=dry_run
            )
        )

    return _combine_evaluations(event, evals)


def format_escalation_alert(outcome: TriageOutcome) -> str:
    """Build deterministic escalation payload for herald (zero System 2 tokens)."""
    iso_ts = datetime.fromtimestamp(outcome.ts, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    investigate_hint = " (auto_investigate=true: consider delegating to analyst)" if outcome.auto_investigate else ""
    return (
        f"[CORTEX ESCALATION]{investigate_hint}\n"
        f"rule: {outcome.winning_rule_name} ({outcome.winning_rule_id})\n"
        f"severity: {outcome.severity}\n"
        f"source: {outcome.source}\n"
        f"timestamp: {iso_ts}\n"
        f"decision_via: {outcome.via}\n"
        f"<event_excerpt>\n{outcome.excerpt}\n</event_excerpt>\n"
        "If live checks show the condition has cleared or is benign, reply with ONLY [SILENT] (no other text)."
    )
