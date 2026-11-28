from app.services.ingestion import parse_log_file
from app.services.investigation import analyze_events


def test_detection_rules_cover_common_failure_categories_and_repetition() -> None:
    messages = [
        "database connection timed out",
        "no space left on device",
        "out of memory: allocation failed",
        "failed login due to invalid credentials",
        "network is unreachable",
        "application crashed with uncaught exception",
        "service failed to start",
        "permission denied opening configuration",
        "invalid configuration value",
        "CPU usage is 95%",
        "repeated probe error",
        "repeated probe error",
        "repeated probe error",
    ]
    log = "\n".join(
        f"2025-04-03T10:00:{index:02}Z ERROR {message}" for index, message in enumerate(messages)
    )
    parsed = parse_log_file("mixed.log", log.encode())
    files = [
        {
            "filename": parsed.filename,
            "size_bytes": len(log),
            "event_count": len(parsed.events),
            "warnings": [],
        }
    ]
    analysis = analyze_events(
        parsed.events,
        files,
        "test-investigation",
        "2025-04-03T10:01:00+00:00",
    )
    repeated_analysis = analyze_events(
        parsed.events,
        files,
        "test-investigation",
        "2025-04-03T10:01:00+00:00",
    )

    assert analysis == repeated_analysis
    rule_ids = {finding["rule_id"] for finding in analysis["findings"]}
    assert {
        "database-connectivity",
        "disk-capacity",
        "memory-exhaustion",
        "authentication-failure",
        "network-connectivity",
        "application-crash",
        "service-failure",
        "permission-error",
        "configuration-error",
        "cpu-pressure",
        "repeated-errors",
    } <= rule_ids
    repeated = next(
        finding for finding in analysis["findings"] if finding["rule_id"] == "repeated-errors"
    )
    assert repeated["event_count"] == 3
    assert repeated["supporting_evidence"][0]["original_line"].endswith("repeated probe error")


def test_time_proximity_alone_does_not_create_correlation() -> None:
    parsed = parse_log_file(
        "timeouts.json",
        b'[{"timestamp":"2025-04-03T10:00:00Z","service":"inventory","message":"request timed out"},'
        b'{"timestamp":"2025-04-03T10:00:02Z","service":"billing","message":"operation timed out"}]',
    )
    analysis = analyze_events(
        parsed.events,
        [{"filename": parsed.filename, "size_bytes": 1, "event_count": 2, "warnings": []}],
        "no-causal-claim",
        "2025-04-03T10:01:00+00:00",
    )

    assert analysis["correlations"] == []
