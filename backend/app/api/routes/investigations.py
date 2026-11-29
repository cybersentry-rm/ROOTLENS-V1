import csv
import logging
import uuid
from datetime import UTC, datetime
from functools import lru_cache
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile, status
from fastapi.responses import Response

from app.api.routes.auth import get_current_user
from app.config.settings import Settings, get_settings
from app.services.history import InvestigationStore
from app.services.ingestion import LogInputError, ParsedFile, parse_log_file, safe_filename
from app.services.investigation import analyze_events
from app.services.reports import json_report, pdf_report

logger = logging.getLogger(__name__)
router = APIRouter(tags=["investigations"])


@lru_cache
def get_investigation_store() -> InvestigationStore:
    return InvestigationStore(get_settings().data_dir / "investigations.sqlite3")


def _http_error(status_code: int, code: str, message: str) -> HTTPException:
    return HTTPException(status_code=status_code, detail={"code": code, "message": message})


async def _parse_uploads(
    uploads: list[UploadFile],
    settings: Settings,
) -> tuple[list[ParsedFile], list[dict[str, Any]], list[dict[str, Any]]]:
    if not uploads:
        raise _http_error(400, "no_files", "Select at least one log file.")
    if len(uploads) > settings.max_upload_files:
        raise _http_error(
            413,
            "too_many_files",
            f"Upload no more than {settings.max_upload_files} files at a time.",
        )

    parsed_files: list[ParsedFile] = []
    events: list[dict[str, Any]] = []
    file_metadata: list[dict[str, Any]] = []
    total_bytes = 0
    try:
        for upload in uploads:
            filename = safe_filename(upload.filename)
            content = bytearray()
            file_bytes = 0
            while True:
                chunk = await upload.read(64 * 1024)
                if not chunk:
                    break
                file_bytes += len(chunk)
                total_bytes += len(chunk)
                if file_bytes > settings.max_upload_size_bytes:
                    raise _http_error(
                        413,
                        "file_too_large",
                        f"{filename} exceeds the {settings.max_upload_size_bytes // (1024 * 1024)} MiB per-file limit.",
                    )
                if total_bytes > settings.max_request_size_bytes:
                    raise _http_error(
                        413,
                        "request_too_large",
                        f"Combined upload exceeds the {settings.max_request_size_bytes // (1024 * 1024)} MiB request limit.",
                    )
                content.extend(chunk)
            try:
                parsed = parse_log_file(filename, bytes(content))
            except LogInputError as error:
                logger.info("Rejected uploaded log file (%s).", type(error).__name__)
                raise _http_error(
                    422,
                    "invalid_log_file",
                    f"{filename}: {error}",
                ) from error
            except csv.Error as error:
                logger.info("Rejected malformed CSV upload.")
                raise _http_error(
                    422, "invalid_csv", f"{filename}: CSV data is malformed."
                ) from error
            parsed_files.append(parsed)
            events.extend(parsed.events)
            file_metadata.append(
                {
                    "filename": parsed.filename,
                    "size_bytes": file_bytes,
                    "event_count": len(parsed.events),
                    "warnings": parsed.warnings,
                }
            )
    finally:
        for upload in uploads:
            await upload.close()
    return parsed_files, events, file_metadata


@router.post("/investigations/validate")
async def validate_upload(
    settings: Annotated[Settings, Depends(get_settings)],
    _: Annotated[dict[str, Any], Depends(get_current_user)],
    files: Annotated[list[UploadFile] | None, File()] = None,
) -> dict[str, Any]:
    _, events, metadata = await _parse_uploads(files or [], settings)
    return {
        "valid": True,
        "files": metadata,
        "event_count": len(events),
        "preview": events[:10],
    }


@router.post("/investigations", status_code=status.HTTP_201_CREATED)
async def create_investigation(
    settings: Annotated[Settings, Depends(get_settings)],
    store: Annotated[InvestigationStore, Depends(get_investigation_store)],
    user: Annotated[dict[str, Any], Depends(get_current_user)],
    files: Annotated[list[UploadFile] | None, File()] = None,
) -> dict[str, Any]:
    _, events, metadata = await _parse_uploads(files or [], settings)
    investigation_id = str(uuid.uuid4())
    analyzed_at = datetime.now(UTC).isoformat()
    analysis = analyze_events(events, metadata, investigation_id, analyzed_at)
    store.save(analysis, user["user_id"])
    return analysis


@router.get("/investigations")
def list_investigations(
    store: Annotated[InvestigationStore, Depends(get_investigation_store)],
    user: Annotated[dict[str, Any], Depends(get_current_user)],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
) -> dict[str, Any]:
    investigations = store.list(limit, user["user_id"])
    return {"investigations": investigations, "count": len(investigations)}


def _get_analysis(investigation_id: str, store: InvestigationStore, user_id: str) -> dict[str, Any]:
    analysis = store.get(investigation_id, user_id)
    if analysis is None:
        raise _http_error(404, "investigation_not_found", "Investigation was not found.")
    return analysis


@router.get("/investigations/{investigation_id}")
def get_investigation(
    investigation_id: str,
    store: Annotated[InvestigationStore, Depends(get_investigation_store)],
    user: Annotated[dict[str, Any], Depends(get_current_user)],
) -> dict[str, Any]:
    return _get_analysis(investigation_id, store, user["user_id"])


@router.get("/investigations/{investigation_id}/events")
def get_event_timeline(
    investigation_id: str,
    store: Annotated[InvestigationStore, Depends(get_investigation_store)],
    user: Annotated[dict[str, Any], Depends(get_current_user)],
) -> dict[str, Any]:
    analysis = _get_analysis(investigation_id, store, user["user_id"])
    return {"investigation_id": investigation_id, "events": analysis["events"]}


@router.get("/investigations/{investigation_id}/correlations")
def get_correlations(
    investigation_id: str,
    store: Annotated[InvestigationStore, Depends(get_investigation_store)],
    user: Annotated[dict[str, Any], Depends(get_current_user)],
) -> dict[str, Any]:
    analysis = _get_analysis(investigation_id, store, user["user_id"])
    return {"investigation_id": investigation_id, "correlations": analysis["correlations"]}


@router.get("/investigations/{investigation_id}/recommendations")
def get_recommendations(
    investigation_id: str,
    store: Annotated[InvestigationStore, Depends(get_investigation_store)],
    user: Annotated[dict[str, Any], Depends(get_current_user)],
) -> dict[str, Any]:
    analysis = _get_analysis(investigation_id, store, user["user_id"])
    recommendations = [
        {
            "finding_id": finding["finding_id"],
            "title": finding["title"],
            "recommendations": finding["recommendations"],
        }
        for finding in analysis["findings"]
    ]
    return {"investigation_id": investigation_id, "findings": recommendations}


@router.get("/investigations/{investigation_id}/findings/{finding_id}")
def get_finding(
    investigation_id: str,
    finding_id: str,
    store: Annotated[InvestigationStore, Depends(get_investigation_store)],
    user: Annotated[dict[str, Any], Depends(get_current_user)],
    mode: Annotated[Literal["technical", "simple"], Query()] = "technical",
) -> dict[str, Any]:
    analysis = _get_analysis(investigation_id, store, user["user_id"])
    finding = next(
        (item for item in analysis["findings"] if item["finding_id"] == finding_id),
        None,
    )
    if finding is None:
        raise _http_error(404, "finding_not_found", "Finding was not found.")
    return {
        **finding,
        "selected_explanation": finding["explanation"][mode],
        "explanation_mode": mode,
    }


@router.get("/investigations/{investigation_id}/report")
def download_report(
    investigation_id: str,
    store: Annotated[InvestigationStore, Depends(get_investigation_store)],
    user: Annotated[dict[str, Any], Depends(get_current_user)],
    format: Annotated[Literal["json", "pdf"], Query()] = "json",
) -> Response:
    analysis = _get_analysis(investigation_id, store, user["user_id"])
    if format == "pdf":
        return Response(
            content=pdf_report(analysis),
            media_type="application/pdf",
            headers={
                "Content-Disposition": f'attachment; filename="rootlens-{investigation_id}.pdf"'
            },
        )
    return Response(
        content=json_report(analysis),
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="rootlens-{investigation_id}.json"'},
    )


@router.delete("/investigations/{investigation_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_investigation(
    investigation_id: str,
    store: Annotated[InvestigationStore, Depends(get_investigation_store)],
    user: Annotated[dict[str, Any], Depends(get_current_user)],
) -> Response:
    if not store.delete(investigation_id, user["user_id"]):
        raise _http_error(404, "investigation_not_found", "Investigation was not found.")
    return Response(status_code=status.HTTP_204_NO_CONTENT)
