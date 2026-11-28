import hashlib
import re
from collections import Counter, defaultdict
from datetime import UTC, datetime
from typing import Any

RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "critical-failure",
        "name": "Critical or fatal event",
        "category": "critical",
        "severity": "critical",
        "pattern": re.compile(r"\b(?:critical|fatal|emergency|panic)\b", re.IGNORECASE),
        "description": "The log explicitly marks this event as critical or fatal.",
        "cause": "A critical failure was recorded by the emitting component.",
        "actions": [
            "Inspect the surrounding events and service health at the recorded time.",
            "Check the component's own diagnostics before restarting or changing configuration.",
        ],
    },
    {
        "id": "database-connectivity",
        "name": "Database connectivity failure",
        "category": "database",
        "severity": "high",
        "pattern": re.compile(
            r"\b(?:database|db|postgres(?:ql)?|mysql|mongodb|redis)\b.{0,80}"
            r"\b(?:connection refused|connection timed? ?out|unavailable|pool exhausted|too many connections)\b"
            r"|\b(?:connection refused|connection timed? ?out|pool exhausted|too many connections)\b"
            r".{0,80}\b(?:database|db|postgres(?:ql)?|mysql|mongodb|redis)\b",
            re.IGNORECASE,
        ),
        "description": "A database-related connection or capacity failure was recorded.",
        "cause": "A database connection or connection-pool availability problem is a plausible cause.",
        "actions": [
            "Verify database availability and recent database-side errors.",
            "Review connection-pool saturation and connection limits.",
            "Compare database and application timestamps for latency or network interruptions.",
        ],
    },
    {
        "id": "disk-capacity",
        "name": "Disk capacity problem",
        "category": "disk",
        "severity": "high",
        "pattern": re.compile(
            r"\b(?:no space left on device|disk full|filesystem full|disk space exhausted|"
            r"volume.{0,30}(?:full|out of space)|(?:disk|filesystem).{0,30}(?:95|9[6-9]|100)\s*%\s*(?:full|used)?)\b",
            re.IGNORECASE,
        ),
        "description": "The log indicates that a disk or filesystem may be full.",
        "cause": "Insufficient free disk capacity is a plausible cause of the recorded failure.",
        "actions": [
            "Check filesystem usage on the affected host.",
            "Identify large files and review log rotation or retention.",
            "Clean up only verified disposable data, or plan a capacity increase.",
        ],
    },
    {
        "id": "memory-exhaustion",
        "name": "Memory exhaustion",
        "category": "memory",
        "severity": "high",
        "pattern": re.compile(
            r"\b(?:out of memory|oom(?:killer)?|memory exhausted|cannot allocate memory|"
            r"memory allocation failed|heap space)\b",
            re.IGNORECASE,
        ),
        "description": "The log indicates that a process or host may have exhausted memory.",
        "cause": "Memory pressure or an allocation failure is a plausible cause.",
        "actions": [
            "Check host and process memory at the recorded time.",
            "Review OOM-killer or runtime diagnostics and recent workload changes.",
            "Confirm whether memory growth is expected before changing resource limits.",
        ],
    },
    {
        "id": "authentication-failure",
        "name": "Authentication failure",
        "category": "authentication",
        "severity": "medium",
        "pattern": re.compile(
            r"\b(?:authentication failed|failed login|invalid credentials|login failure|"
            r"unauthorized access|invalid password|access token expired)\b",
            re.IGNORECASE,
        ),
        "description": "The log records an unsuccessful authentication attempt.",
        "cause": "An invalid, expired, or misconfigured credential is possible; the log alone does not establish intent.",
        "actions": [
            "Review nearby authentication events and verify the affected account through approved procedures.",
            "Check credential or token expiry and service permissions.",
            "Treat repeated attempts as a signal to review access controls, not proof of malicious activity.",
        ],
    },
    {
        "id": "network-connectivity",
        "name": "Network connectivity failure",
        "category": "network",
        "severity": "medium",
        "pattern": re.compile(
            r"\b(?:connection timed? ?out|network is unreachable|host is unreachable|"
            r"connection reset by peer|no route to host|name or service not known|dns lookup failed)\b",
            re.IGNORECASE,
        ),
        "description": "The log reports a network, name-resolution, or remote-connection failure.",
        "cause": "A network path, remote endpoint, or name-resolution problem is plausible.",
        "actions": [
            "Verify reachability and DNS resolution for the named endpoint.",
            "Compare this event with service and network-device logs at the same time.",
            "Check whether a timeout reflects a remote outage, network delay, or local resource pressure.",
        ],
    },
    {
        "id": "application-crash",
        "name": "Application or process crash",
        "category": "application",
        "severity": "high",
        "pattern": re.compile(
            r"\b(?:application crashed|process crashed|segmentation fault|segfault|"
            r"uncaught exception|unhandled exception|panic:|fatal exception|core dumped)\b",
            re.IGNORECASE,
        ),
        "description": "The log indicates an application crash or unhandled failure.",
        "cause": "An unhandled application error or process-level failure is plausible.",
        "actions": [
            "Inspect the stack trace and events immediately preceding the crash.",
            "Check the deployed version and recent configuration or dependency changes.",
            "Confirm the process recovered and review any affected requests or jobs.",
        ],
    },
    {
        "id": "service-failure",
        "name": "Service startup or availability failure",
        "category": "service",
        "severity": "high",
        "pattern": re.compile(
            r"\b(?:service failed to start|failed to start service|service unavailable|"
            r"service entered failed state|unit .* failed|health check failed)\b",
            re.IGNORECASE,
        ),
        "description": "The log reports a service startup, health-check, or availability failure.",
        "cause": "A service dependency, startup, or health-check issue is plausible.",
        "actions": [
            "Inspect the service's startup logs and dependency health.",
            "Check service-manager status and recent deployment or configuration changes.",
            "Validate recovery and dependent-service impact before restarting.",
        ],
    },
    {
        "id": "permission-error",
        "name": "Permission or access error",
        "category": "permissions",
        "severity": "medium",
        "pattern": re.compile(
            r"\b(?:permission denied|access denied|operation not permitted|"
            r"insufficient privileges|forbidden)\b",
            re.IGNORECASE,
        ),
        "description": "The log reports that an operation was denied by an access control.",
        "cause": "A permission, ownership, or authorization mismatch is plausible.",
        "actions": [
            "Verify the service identity and required resource permissions.",
            "Review recent role, policy, file ownership, or configuration changes.",
            "Grant only the minimum permission needed to perform the intended operation.",
        ],
    },
    {
        "id": "configuration-error",
        "name": "Configuration error",
        "category": "configuration",
        "severity": "medium",
        "pattern": re.compile(
            r"\b(?:invalid configuration|configuration error|config parse error|"
            r"missing required setting|unknown configuration key|invalid config value)\b",
            re.IGNORECASE,
        ),
        "description": "The log indicates an invalid or incomplete configuration.",
        "cause": "A configuration value or format mismatch is plausible.",
        "actions": [
            "Validate the active configuration against the deployed version's schema.",
            "Check recent configuration changes and required environment variables.",
            "Avoid exposing secrets when sharing configuration excerpts.",
        ],
    },
    {
        "id": "cpu-pressure",
        "name": "High CPU utilization",
        "category": "cpu",
        "severity": "medium",
        "pattern": re.compile(
            r"\b(?:cpu|processor)\b.{0,32}\b(?:9\d|100)\s*%(?!\w)|\b(?:9\d|100)\s*%(?!\w)\s*(?:cpu|processor)\b",
            re.IGNORECASE,
        ),
        "description": "The log reports CPU utilization at or above 90 percent.",
        "cause": "High CPU pressure is possible and should be confirmed with host metrics.",
        "actions": [
            "Check host CPU metrics and the top processes for the reported interval.",
            "Correlate with request volume, scheduled jobs, and latency.",
            "Confirm sustained resource pressure before resizing or terminating workloads.",
        ],
    },
    {
        "id": "timeout",
        "name": "Operation timeout",
        "category": "timeout",
        "severity": "low",
        "pattern": re.compile(
            r"\b(?:operation|request|query|task|job|read|write)?\s*timed? ?out\b", re.IGNORECASE
        ),
        "description": "The log reports that an operation exceeded its time limit.",
        "cause": "A slow dependency, overloaded component, or unsuitable timeout is possible.",
        "actions": [
            "Identify the timed-out operation and check dependency latency.",
            "Compare the event with CPU, memory, network, and database signals.",
            "Adjust timeouts only after confirming expected operation duration and retry behavior.",
        ],
    },
)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
RELATED_CATEGORIES = {
    frozenset(("database", "application")),
    frozenset(("database", "service")),
    frozenset(("network", "application")),
    frozenset(("network", "service")),
    frozenset(("network", "database")),
    frozenset(("disk", "application")),
    frozenset(("disk", "service")),
    frozenset(("memory", "application")),
    frozenset(("memory", "service")),
    frozenset(("cpu", "application")),
    frozenset(("cpu", "service")),
    frozenset(("timeout", "database")),
    frozenset(("timeout", "network")),
    frozenset(("timeout", "application")),
    frozenset(("authentication", "application")),
    frozenset(("permissions", "application")),
    frozenset(("configuration", "service")),
    frozenset(("application", "service")),
}
RECOVERY_PATTERN = re.compile(
    r"\b(?:recovered|recovery complete|back to normal|service healthy|healthy|"
    r"connection established|login succeeded|disk space available)\b",
    re.IGNORECASE,
)


def _event_digest(event: dict[str, Any], index: int) -> str:
    identity = f"{event['source']}:{event['line_number']}:{index}:{event['original_line']}"
    return hashlib.sha256(identity.encode("utf-8")).hexdigest()[:16]


def _parse_time(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is not None:
        return parsed.astimezone(UTC).replace(tzinfo=None)
    return parsed


def _component(event: dict[str, Any]) -> str:
    return event.get("service") or event.get("hostname") or event["source"]


def _match_events(events: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    matches: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        content = f"{event.get('level') or ''} {event['message']} {event['original_line']}"
        for rule in RULES:
            if rule["pattern"].search(content):
                matches[rule["id"]].append(event)

    repeated: dict[tuple[str, str], list[dict[str, Any]]] = defaultdict(list)
    for event in events:
        normalized_message = re.sub(r"\s+", " ", event["message"].strip().lower())
        if normalized_message:
            repeated[(_component(event), normalized_message)].append(event)
    for group in repeated.values():
        if len(group) < 3:
            continue
        matches["repeated-errors"].extend(group)
    return matches


def _rules_by_id() -> dict[str, dict[str, Any]]:
    definitions = {rule["id"]: rule for rule in RULES}
    definitions["repeated-errors"] = {
        "id": "repeated-errors",
        "name": "Repeated identical errors",
        "category": "repeated",
        "severity": "medium",
        "description": "The same message occurred at least three times for one component.",
        "cause": "A recurring error condition is present; its underlying cause is not established by repetition alone.",
        "actions": [
            "Review all occurrences and check whether the condition is still active.",
            "Inspect the source component and any correlated earlier failures.",
            "Avoid suppressing the message until its impact and cause are understood.",
        ],
    }
    return definitions


def _correlate(
    events: list[dict[str, Any]],
    event_categories: dict[str, set[str]],
) -> list[dict[str, Any]]:
    relevant = [event for event in events if event_categories.get(event["event_id"])]
    parent = {event["event_id"]: event["event_id"] for event in relevant}
    event_by_id = {event["event_id"]: event for event in relevant}
    reasons: dict[tuple[str, str], str] = {}

    def find(event_id: str) -> str:
        while parent[event_id] != event_id:
            parent[event_id] = parent[parent[event_id]]
            event_id = parent[event_id]
        return event_id

    for index, left in enumerate(relevant):
        left_time = _parse_time(left.get("timestamp"))
        if left_time is None:
            continue
        for right in relevant[index + 1 :]:
            right_time = _parse_time(right.get("timestamp"))
            if right_time is None or abs((right_time - left_time).total_seconds()) > 300:
                continue
            same_component = (
                bool(left.get("service") or left.get("hostname"))
                and _component(left).casefold() == _component(right).casefold()
            )
            category_related = any(
                frozenset((left_category, right_category)) in RELATED_CATEGORIES
                for left_category in event_categories[left["event_id"]]
                for right_category in event_categories[right["event_id"]]
            )
            if not (same_component or category_related):
                continue
            left_root, right_root = find(left["event_id"]), find(right["event_id"])
            if left_root != right_root:
                parent[right_root] = left_root
            pair = tuple(sorted((left["event_id"], right["event_id"])))
            reasons[pair] = (
                "Events share a component and occur within five minutes; timing is context, not proof of causation."
                if same_component
                else "Events have operationally related categories and occur within five minutes; timing is context, not proof of causation."
            )

    clusters: dict[str, list[str]] = defaultdict(list)
    for event in relevant:
        clusters[find(event["event_id"])].append(event["event_id"])
    correlations: list[dict[str, Any]] = []
    for ids in clusters.values():
        if len(ids) < 2:
            continue
        ids.sort(
            key=lambda event_id: (
                _parse_time(event_by_id[event_id].get("timestamp"))
                or datetime.max.replace(tzinfo=None),
                event_by_id[event_id]["source"],
                event_by_id[event_id]["line_number"],
            )
        )
        categories = sorted(
            {category for event_id in ids for category in event_categories[event_id]}
        )
        pair_reasons = [
            reason for pair, reason in reasons.items() if pair[0] in ids and pair[1] in ids
        ]
        correlations.append(
            {
                "correlation_id": "corr-" + hashlib.sha256("|".join(ids).encode()).hexdigest()[:10],
                "event_ids": ids,
                "categories": categories,
                "reasoning": sorted(set(pair_reasons)),
                "causal_claim": False,
            }
        )
    return correlations


def analyze_events(
    events: list[dict[str, Any]],
    files: list[dict[str, Any]],
    investigation_id: str,
    analyzed_at: str,
) -> dict[str, Any]:
    ordered = sorted(
        events,
        key=lambda event: (
            _parse_time(event.get("timestamp")) or datetime.max.replace(tzinfo=None),
            event["source"],
            event["line_number"],
        ),
    )
    for index, event in enumerate(ordered, start=1):
        event["event_id"] = "evt-" + _event_digest(event, index)
    matches = _match_events(ordered)
    definitions = _rules_by_id()
    event_categories: dict[str, set[str]] = defaultdict(set)
    rule_events: dict[str, list[dict[str, Any]]] = {}
    for rule_id, matched in matches.items():
        deduplicated = {event["event_id"]: event for event in matched}
        rule_events[rule_id] = list(deduplicated.values())
        for event in deduplicated.values():
            event_categories[event["event_id"]].add(definitions[rule_id]["category"])

    correlations = _correlate(ordered, event_categories)
    correlations_by_event: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for correlation in correlations:
        for event_id in correlation["event_ids"]:
            correlations_by_event[event_id].append(correlation)

    findings: list[dict[str, Any]] = []
    for rule_id, matched in rule_events.items():
        rule = definitions[rule_id]
        groups: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for event in matched:
            groups[_component(event)].append(event)
        for component, group in groups.items():
            group.sort(
                key=lambda event: (
                    _parse_time(event.get("timestamp")) or datetime.max.replace(tzinfo=None),
                    event["line_number"],
                )
            )
            group_ids = {event["event_id"] for event in group}
            correlation_ids = {
                correlation["correlation_id"]
                for event in group
                for correlation in correlations_by_event[event["event_id"]]
            }
            related_correlations = [
                correlation
                for correlation in correlations
                if correlation["correlation_id"] in correlation_ids
            ]
            related_ids = {
                event_id
                for correlation in related_correlations
                for event_id in correlation["event_ids"]
            }
            related_events = [
                event
                for event in ordered
                if event["event_id"] in related_ids and event["event_id"] not in group_ids
            ]
            earlier_rules = [
                (other_rule_id, definitions[other_rule_id], event)
                for other_rule_id, other_group in rule_events.items()
                if other_rule_id != rule_id
                for event in other_group
                if event["event_id"] in related_ids
                and _parse_time(event.get("timestamp")) is not None
                and _parse_time(group[0].get("timestamp")) is not None
                and _parse_time(event["timestamp"]) < _parse_time(group[0]["timestamp"])
            ]

            support = [
                {
                    "event_id": event["event_id"],
                    "timestamp": event.get("timestamp"),
                    "source": event["source"],
                    "line_number": event["line_number"],
                    "message": event["message"],
                    "original_line": event["original_line"],
                }
                for event in group
            ]
            candidates: list[dict[str, Any]] = []
            direct_score = min(0.9, 0.48 + (0.12 if len(group) >= 3 else 0.0))
            direct_score += (
                0.08 if any(event.get("level") in {"CRITICAL", "FATAL"} for event in group) else 0.0
            )
            candidates.append(
                {
                    "candidate": rule["cause"],
                    "score": round(direct_score, 2),
                    "confidence": "moderate" if direct_score >= 0.6 else "low",
                    "evidence_event_ids": [event["event_id"] for event in group],
                    "reasoning": [
                        f"{len(group)} event(s) matched the {rule['name']} rule.",
                        "The score reflects rule match and recurrence only; it is not proof of causation.",
                    ],
                }
            )
            for earlier_rule_id, earlier_rule, earlier_event in earlier_rules:
                candidates.append(
                    {
                        "candidate": earlier_rule["cause"],
                        "score": 0.64,
                        "confidence": "moderate",
                        "evidence_event_ids": [earlier_event["event_id"], group[0]["event_id"]],
                        "reasoning": [
                            f"A {earlier_rule['category']} event precedes this finding in a correlated sequence.",
                            "Temporal order is supporting context and does not establish causation.",
                        ],
                        "source_rule_id": earlier_rule_id,
                    }
                )
            candidates.sort(key=lambda candidate: (-candidate["score"], candidate["candidate"]))
            finding_seed = f"{investigation_id}:{rule_id}:{component}:{group[0]['event_id']}"
            finding_id = "find-" + hashlib.sha256(finding_seed.encode()).hexdigest()[:12]
            last_time = next(
                (event["timestamp"] for event in reversed(group) if event.get("timestamp")),
                None,
            )
            contributing = [
                {
                    "event_id": event["event_id"],
                    "category": category,
                    "message": event["message"],
                    "timestamp": event.get("timestamp"),
                }
                for event in related_events
                for category in sorted(event_categories[event["event_id"]])
            ]
            simple_cause = (
                "The logs show this problem, but they do not prove exactly what caused it. "
                "The highest-ranked explanation is a possibility to investigate."
            )
            findings.append(
                {
                    "finding_id": finding_id,
                    "rule_id": rule_id,
                    "title": rule["name"],
                    "category": rule["category"],
                    "severity": rule["severity"],
                    "description": rule["description"],
                    "first_occurrence": group[0].get("timestamp"),
                    "last_occurrence": last_time,
                    "affected_component": component,
                    "event_count": len(group),
                    "primary_event_id": group[0]["event_id"],
                    "supporting_evidence": support,
                    "related_events": [
                        {
                            "event_id": event["event_id"],
                            "timestamp": event.get("timestamp"),
                            "source": event["source"],
                            "line_number": event["line_number"],
                            "message": event["message"],
                            "original_line": event["original_line"],
                        }
                        for event in related_events
                    ],
                    "correlation_ids": sorted(correlation_ids),
                    "contributing_factors": contributing,
                    "unknown_information": [
                        "The available log evidence does not establish the underlying cause.",
                        "Independent host, service, and dependency metrics were not provided for confirmation.",
                    ],
                    "contradictory_evidence": [
                        {
                            "event_id": event["event_id"],
                            "message": event["message"],
                            "note": "Recovery/healthy-state text is present, but does not disprove the recorded event.",
                        }
                        for event in ordered
                        if bool(event.get("service") or event.get("hostname"))
                        and _component(event).casefold() == component.casefold()
                        if event.get("timestamp")
                        and group[0].get("timestamp")
                        and _parse_time(event["timestamp"]) is not None
                        and _parse_time(group[0]["timestamp"]) is not None
                        and abs(
                            (
                                _parse_time(event["timestamp"]) - _parse_time(group[0]["timestamp"])
                            ).total_seconds()
                        )
                        <= 300
                        and RECOVERY_PATTERN.search(event["message"])
                    ],
                    "root_cause_candidates": candidates,
                    "probable_root_cause": candidates[0]["candidate"],
                    "evidence_strength": candidates[0]["confidence"],
                    "conclusion": (
                        f"Observed: {rule['description']} ({len(group)} event(s)). "
                        f"Possible explanation: {candidates[0]['candidate']} "
                        "This remains a hypothesis; the available logs do not establish causality."
                    ),
                    "explanation": {
                        "technical": (
                            f"{rule['description']} Matched {len(group)} event(s) for {component}. "
                            + (
                                f"{len(related_events)} related event(s) appear within a five-minute correlated window. "
                                if related_events
                                else "No related detected events met the correlation criteria. "
                            )
                            + "Correlation uses timestamps with shared-component or related-category evidence; temporal proximity alone is not causal proof."
                        ),
                        "simple": simple_cause,
                    },
                    "recommendations": [
                        {
                            "title": action,
                            "reason": rule["description"],
                            "evidence_event_ids": [e["event_id"] for e in group],
                        }
                        for action in rule["actions"]
                    ],
                }
            )

    findings.sort(
        key=lambda finding: (
            SEVERITY_ORDER[finding["severity"]],
            finding.get("first_occurrence") or "",
            finding["finding_id"],
        )
    )
    severity_counts = Counter(finding["severity"] for finding in findings)
    component_counts = Counter(finding["affected_component"] for finding in findings)
    return {
        "investigation_id": investigation_id,
        "analyzed_at": analyzed_at,
        "files": files,
        "summary": {
            "total_files": len(files),
            "total_events": len(ordered),
            "total_findings": len(findings),
            "severity_counts": {
                "critical": severity_counts.get("critical", 0),
                "high": severity_counts.get("high", 0),
                "medium": severity_counts.get("medium", 0),
                "low": severity_counts.get("low", 0),
            },
            "most_affected_components": [
                {"component": component, "finding_count": count}
                for component, count in component_counts.most_common(5)
            ],
        },
        "findings": findings,
        "events": ordered,
        "correlations": correlations,
        "conclusion": (
            f"Processed {len(ordered)} event(s) from {len(files)} file(s) and identified "
            f"{len(findings)} finding(s). Findings are rule-based observations; probable causes "
            "are hypotheses that require operational confirmation."
        ),
    }
