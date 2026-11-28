import csv
import io
import json
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import PureWindowsPath
from typing import Any

SUPPORTED_EXTENSIONS = {".log", ".txt", ".csv", ".json"}
TIMESTAMP_PATTERN = re.compile(
    r"(?P<timestamp>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?)"
)
LEVEL_PATTERN = re.compile(
    r"\b(TRACE|DEBUG|INFO|NOTICE|WARN(?:ING)?|ERROR|ERR|CRITICAL|FATAL)\b", re.IGNORECASE
)
SYSLOG_HEAD_PATTERN = re.compile(
    r"^\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\s+(?P<host>\S+)\s+(?P<service>[\w./-]+?)(?:\[(?P<pid>\d+)\])?:"
)
SYSLOG_TIMESTAMP_PATTERN = re.compile(r"^(?P<timestamp>\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")


class LogInputError(ValueError):
    pass


@dataclass(frozen=True)
class ParsedFile:
    filename: str
    events: list[dict[str, Any]]
    warnings: list[str]


def safe_filename(filename: str | None) -> str:
    name = PureWindowsPath((filename or "upload.log").replace("/", "\\")).name
    name = "".join(char for char in name if char.isprintable() and char not in '<>:"/\\|?*')
    return name[:160] or "upload.log"


def _normal_key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(value).lower())


def _get_field(record: dict[str, Any], names: tuple[str, ...]) -> Any:
    normalized = {_normal_key(key): value for key, value in record.items()}
    for name in names:
        value = normalized.get(_normal_key(name))
        if value is not None and value != "":
            return value
    return None


def _timestamp(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value).strip()
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return text[:80] if text else None
    return parsed.isoformat()


def _level(value: Any) -> str | None:
    if value is None:
        return None
    level = str(value).strip().upper()
    if level in {"WARN"}:
        return "WARNING"
    if level in {"ERR"}:
        return "ERROR"
    return level or None


def _make_event(
    *,
    source: str,
    line_number: int,
    original_line: str,
    message: str,
    record: dict[str, Any] | None = None,
) -> dict[str, Any]:
    fields = record or {}
    timestamp = _get_field(fields, ("timestamp", "time", "@timestamp", "date", "datetime"))
    level = _get_field(fields, ("level", "severity", "loglevel", "log_level"))
    host = _get_field(fields, ("hostname", "host", "computer", "node"))
    service = _get_field(fields, ("service", "application", "app", "logger", "component"))
    pid = _get_field(fields, ("pid", "processid", "process_id", "process"))
    event_id = _get_field(fields, ("eventid", "event_id", "code", "id"))
    return {
        "event_id": "",
        "timestamp": _timestamp(timestamp),
        "level": _level(level),
        "hostname": str(host)[:255] if host is not None else None,
        "service": str(service)[:255] if service is not None else None,
        "process_id": str(pid)[:64] if pid is not None else None,
        "source": source,
        "line_number": line_number,
        "event_code": str(event_id)[:128] if event_id is not None else None,
        "message": str(message)[:12000],
        "original_line": original_line[:12000],
    }


def _parse_plain(source: str, text: str) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for line_number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        timestamp_match = TIMESTAMP_PATTERN.search(line)
        syslog_timestamp_match = SYSLOG_TIMESTAMP_PATTERN.match(line)
        level_match = LEVEL_PATTERN.search(line)
        head_match = SYSLOG_HEAD_PATTERN.match(line)
        message_start = level_match.end() if level_match else 0
        message = line[message_start:].strip(" :-") or line
        event = _make_event(
            source=source,
            line_number=line_number,
            original_line=line,
            message=message,
        )
        if timestamp_match:
            event["timestamp"] = _timestamp(timestamp_match.group("timestamp"))
        elif syslog_timestamp_match:
            event["timestamp"] = syslog_timestamp_match.group("timestamp")
        if level_match:
            event["level"] = _level(level_match.group(1))
        if head_match:
            event["hostname"] = head_match.group("host")
            event["service"] = head_match.group("service")
            event["process_id"] = head_match.group("pid")
        events.append(event)
    return events


def _record_message(record: dict[str, Any]) -> str:
    message = _get_field(record, ("message", "msg", "description", "log", "event"))
    return (
        str(message)
        if message is not None
        else json.dumps(record, ensure_ascii=False, sort_keys=True)
    )


def _parse_json(source: str, text: str) -> tuple[list[dict[str, Any]], list[str]]:
    warnings: list[str] = []
    records: list[tuple[int, str, dict[str, Any]]] = []
    try:
        document = json.loads(text)
        if isinstance(document, dict):
            entries = document.get("events", document.get("logs", [document]))
            if not isinstance(entries, list):
                raise LogInputError("JSON 'events' or 'logs' must be an array.")
            for index, item in enumerate(entries, start=1):
                if isinstance(item, dict):
                    records.append((index, json.dumps(item, ensure_ascii=False), item))
                else:
                    warnings.append(f"JSON entry {index} is not an object and was skipped.")
        elif isinstance(document, list):
            for index, item in enumerate(document, start=1):
                if isinstance(item, dict):
                    records.append((index, json.dumps(item, ensure_ascii=False), item))
                else:
                    warnings.append(f"JSON entry {index} is not an object and was skipped.")
        else:
            raise LogInputError("JSON file must contain an object or an array of objects.")
    except json.JSONDecodeError:
        valid_lines = 0
        for line_number, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            try:
                item = json.loads(line)
            except json.JSONDecodeError:
                warnings.append(f"Malformed JSON line {line_number} was skipped.")
                continue
            if isinstance(item, dict):
                records.append((line_number, line, item))
                valid_lines += 1
            else:
                warnings.append(f"JSON line {line_number} is not an object and was skipped.")
        if not valid_lines:
            raise LogInputError("The file is not valid JSON or JSON Lines.")

    events = [
        _make_event(
            source=source,
            line_number=line_number,
            original_line=original_line,
            message=_record_message(record),
            record=record,
        )
        for line_number, original_line, record in records
    ]
    return events, warnings


def _parse_csv(source: str, text: str) -> tuple[list[dict[str, Any]], list[str]]:
    reader = csv.DictReader(io.StringIO(text, newline=""))
    if not reader.fieldnames:
        raise LogInputError("CSV file must include a header row.")
    events: list[dict[str, Any]] = []
    previous_line = 1
    lines = text.splitlines()
    for row in reader:
        ending_line = reader.line_num
        original_line = "\n".join(lines[previous_line:ending_line])
        previous_line = ending_line
        if not any(value and str(value).strip() for value in row.values()):
            continue
        events.append(
            _make_event(
                source=source,
                line_number=ending_line,
                original_line=original_line,
                message=_record_message(row),
                record=row,
            )
        )
    return events, []


def parse_log_file(filename: str | None, content: bytes) -> ParsedFile:
    safe_name = safe_filename(filename)
    suffix = PureWindowsPath(safe_name).suffix.lower()
    if suffix not in SUPPORTED_EXTENSIONS:
        raise LogInputError("Unsupported file extension. Upload .log, .txt, .csv, or .json files.")
    if not content:
        raise LogInputError("The uploaded file is empty.")
    try:
        text = content.decode("utf-8-sig")
        decode_warning: list[str] = []
    except UnicodeDecodeError:
        text = content.decode("latin-1")
        decode_warning = ["File was decoded as Latin-1 because it is not valid UTF-8."]
    if not text.strip():
        raise LogInputError("The uploaded file contains no log entries.")

    if suffix == ".json":
        events, warnings = _parse_json(safe_name, text)
    elif suffix == ".csv":
        events, warnings = _parse_csv(safe_name, text)
    else:
        events, warnings = _parse_plain(safe_name, text), []
    if not events:
        raise LogInputError("No log entries could be parsed from this file.")
    return ParsedFile(safe_name, events, decode_warning + warnings)
