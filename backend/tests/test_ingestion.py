import pytest

from app.services.ingestion import LogInputError, parse_log_file


def test_csv_normalizes_common_fields_and_preserves_original_row() -> None:
    parsed = parse_log_file(
        "server.csv",
        b"timestamp,level,hostname,service,pid,message\n"
        b"2025-04-03T10:00:00Z,ERROR,node-1,api,42,database connection timed out\n",
    )

    assert len(parsed.events) == 1
    event = parsed.events[0]
    assert event["timestamp"] == "2025-04-03T10:00:00+00:00"
    assert event["level"] == "ERROR"
    assert event["hostname"] == "node-1"
    assert event["service"] == "api"
    assert event["process_id"] == "42"
    assert event["message"] == "database connection timed out"
    assert "database connection timed out" in event["original_line"]


def test_json_lines_keeps_valid_records_and_reports_bad_lines() -> None:
    parsed = parse_log_file(
        "events.json",
        b'{"timestamp":"2025-04-03T10:00:00Z","level":"INFO","message":"started"}\n{malformed}\n',
    )

    assert len(parsed.events) == 1
    assert parsed.events[0]["message"] == "started"
    assert parsed.warnings == ["Malformed JSON line 2 was skipped."]


def test_syslog_timestamp_and_component_are_extracted() -> None:
    parsed = parse_log_file("syslog.log", b"Nov  6 08:04:05 node-1 sshd[245]: ERROR failed login\n")

    event = parsed.events[0]
    assert event["timestamp"] == "Nov  6 08:04:05"
    assert event["hostname"] == "node-1"
    assert event["service"] == "sshd"
    assert event["process_id"] == "245"
    assert event["original_line"].endswith("failed login")


@pytest.mark.parametrize(
    ("filename", "content", "message"),
    [
        ("bad.exe", b"not a log", "Unsupported file extension"),
        ("empty.log", b" \n", "contains no log entries"),
        ("invalid.json", b"{not json}", "not valid JSON"),
    ],
)
def test_invalid_files_fail_with_explicit_reason(
    filename: str,
    content: bytes,
    message: str,
) -> None:
    with pytest.raises(LogInputError, match=message):
        parse_log_file(filename, content)
