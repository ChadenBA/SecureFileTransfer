"""SecureFileTransfer API: upload/download with threat detection and integrity checks."""
import datetime
import logging
import re
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, File, Form, HTTPException, Request, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest
from sqlalchemy import func, text
from sqlalchemy.orm import Session

from . import metrics
from .audit import audit, setup_logging
from .config import settings
from .db import SessionLocal, engine, get_db, init_db
from .models import FileMeta
from .scanner import Scanner, clamd_ping
from .storage import UploadTooLarge, move_to, sanitize_filename, save_stream, sha256_file

setup_logging()
log = logging.getLogger("sft.api")
SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_db()
    app.state.scanner = Scanner(settings)
    _refresh_file_gauges()
    log.info("SecureFileTransfer started")
    yield


app = FastAPI(title="SecureFileTransfer", version="1.0.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=False,
    allow_methods=["GET", "POST", "DELETE"],
    allow_headers=["*"],
    expose_headers=["X-File-SHA256", "Content-Disposition"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


def _client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "unknown")


def _refresh_file_gauges() -> None:
    with SessionLocal() as db:
        rows = dict(db.query(FileMeta.quarantined, func.count()).group_by(FileMeta.quarantined).all())
    metrics.FILES_STORED.labels(quarantined="false").set(rows.get(False, 0))
    metrics.FILES_STORED.labels(quarantined="true").set(rows.get(True, 0))


def _get_meta(db: Session, file_id: int) -> FileMeta:
    meta = db.get(FileMeta, file_id)
    if not meta:
        raise HTTPException(status_code=404, detail="file not found")
    return meta


def _file_path(meta: FileMeta):
    return (settings.quarantine_dir if meta.quarantined else settings.storage_dir) / meta.stored_name


# ------------------------------------------------------------------ health
@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/ready")
def ready(request: Request):
    checks = {"database": False, "clamav": None, "yara": request.app.state.scanner.yara_rules is not None}
    try:
        with engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        checks["database"] = True
    except Exception as exc:  # noqa: BLE001
        log.error("db readiness failed: %s", exc)
    if settings.clamav_enabled:
        checks["clamav"] = clamd_ping(settings)
        metrics.SCANNER_UP.labels(engine="clamav").set(int(checks["clamav"]))
    if not checks["database"]:
        raise HTTPException(status_code=503, detail=checks)
    return {"status": "ready", "checks": checks}


# ------------------------------------------------------------------ upload
@app.post("/upload", status_code=201)
def upload_file(
    request: Request,
    file: UploadFile = File(...),
    expected_sha256: str | None = Form(None),
    db: Session = Depends(get_db),
):
    """Upload a file. If `expected_sha256` is given, the transfer is verified against it."""
    ip = _client_ip(request)
    filename = sanitize_filename(file.filename)
    if expected_sha256 and not SHA256_RE.match(expected_sha256):
        raise HTTPException(status_code=422, detail="expected_sha256 must be 64 hex characters")

    try:
        saved = save_stream(file.file, settings.storage_dir, settings.max_upload_bytes)
    except UploadTooLarge:
        metrics.UPLOADS.labels(status="rejected").inc()
        audit("upload_rejected", logging.WARNING, reason="too_large", filename=filename, client_ip=ip)
        raise HTTPException(status_code=413, detail=f"file larger than {settings.max_upload_bytes} bytes") from None

    path = saved["path"]
    if saved["size"] == 0:
        path.unlink(missing_ok=True)
        metrics.UPLOADS.labels(status="rejected").inc()
        raise HTTPException(status_code=400, detail="empty file")

    if expected_sha256 and expected_sha256.lower() != saved["sha256"]:
        path.unlink(missing_ok=True)
        metrics.UPLOADS.labels(status="rejected").inc()
        metrics.INTEGRITY_FAILURES.inc()
        audit("upload_integrity_mismatch", logging.WARNING, filename=filename, client_ip=ip,
              expected=expected_sha256.lower(), actual=saved["sha256"])
        raise HTTPException(status_code=400, detail="integrity check failed: sha256 mismatch")

    report = request.app.state.scanner.scan(path, saved["sha256"])
    if report.infected:
        move_to(path, settings.quarantine_dir)

    meta = FileMeta(
        filename=filename,
        stored_name=saved["stored_name"],
        size=saved["size"],
        sha256=saved["sha256"],
        content_type=(file.content_type or "application/octet-stream")[:255],
        uploader_ip=ip,
        scan_status=report.status,
        scan_engine=report.engine,
        scan_details=report.details[:4000] or None,
        quarantined=report.infected,
    )
    try:
        db.add(meta)
        db.commit()
        db.refresh(meta)
    except Exception:
        db.rollback()
        _file_path(meta).unlink(missing_ok=True)
        log.exception("failed to persist upload metadata")
        raise HTTPException(status_code=500, detail="could not store file metadata") from None

    if report.infected:
        metrics.UPLOADS.labels(status="quarantined").inc()
        audit("threat_detected", logging.WARNING, file_id=meta.id, filename=filename, sha256=meta.sha256,
              size=meta.size, client_ip=ip, engine=report.engine, details=report.details)
    else:
        metrics.UPLOADS.labels(status="clean").inc()
        metrics.UPLOAD_BYTES.inc(meta.size)
        audit("file_uploaded", file_id=meta.id, filename=filename, sha256=meta.sha256, size=meta.size,
              client_ip=ip, scan_status=report.status, scan_details=report.details or None)
    _refresh_file_gauges()
    return {**meta.to_dict(), "scan": report.to_dict()}


# ------------------------------------------------------------------ metadata
@app.get("/files")
def list_files(db: Session = Depends(get_db)):
    return [f.to_dict() for f in db.query(FileMeta).order_by(FileMeta.id.desc()).all()]


@app.get("/files/{file_id}")
def get_file(file_id: int, db: Session = Depends(get_db)):
    return _get_meta(db, file_id).to_dict()


@app.post("/files/{file_id}/verify")
def verify_file(file_id: int, request: Request, db: Session = Depends(get_db)):
    """Re-hash the stored file and compare with the hash recorded at upload."""
    meta = _get_meta(db, file_id)
    path = _file_path(meta)
    if not path.exists():
        raise HTTPException(status_code=404, detail="file missing from storage")
    actual = sha256_file(path)
    ok = actual == meta.sha256
    meta.last_verified_at = datetime.datetime.now(datetime.timezone.utc)
    db.commit()
    if not ok:
        metrics.INTEGRITY_FAILURES.inc()
        audit("integrity_failure", logging.ERROR, file_id=meta.id, filename=meta.filename,
              expected=meta.sha256, actual=actual, client_ip=_client_ip(request))
    return {"id": meta.id, "intact": ok, "expected_sha256": meta.sha256, "actual_sha256": actual}


@app.delete("/files/{file_id}", status_code=204)
def delete_file(file_id: int, request: Request, db: Session = Depends(get_db)):
    meta = _get_meta(db, file_id)
    _file_path(meta).unlink(missing_ok=True)
    db.delete(meta)
    db.commit()
    audit("file_deleted", file_id=file_id, filename=meta.filename, client_ip=_client_ip(request))
    _refresh_file_gauges()
    return Response(status_code=204)


# ------------------------------------------------------------------ download
@app.get("/download/{file_id}")
def download(file_id: int, request: Request, db: Session = Depends(get_db)):
    ip = _client_ip(request)
    meta = db.get(FileMeta, file_id)
    if not meta:
        metrics.DOWNLOADS.labels(status="not_found").inc()
        raise HTTPException(status_code=404, detail="file not found")

    if meta.quarantined:
        metrics.DOWNLOADS.labels(status="blocked").inc()
        audit("download_blocked", logging.WARNING, file_id=meta.id, filename=meta.filename,
              reason="quarantined", client_ip=ip)
        raise HTTPException(status_code=403, detail="file is quarantined")

    path = settings.storage_dir / meta.stored_name
    if not path.exists():
        metrics.DOWNLOADS.labels(status="not_found").inc()
        raise HTTPException(status_code=404, detail="file missing from storage")

    # Integrity check before serving: detects tampering of data at rest.
    if sha256_file(path) != meta.sha256:
        metrics.DOWNLOADS.labels(status="integrity_failure").inc()
        metrics.INTEGRITY_FAILURES.inc()
        audit("integrity_failure", logging.ERROR, file_id=meta.id, filename=meta.filename,
              expected=meta.sha256, client_ip=ip)
        raise HTTPException(status_code=409, detail="integrity check failed: stored file was modified")

    meta.download_count += 1
    db.commit()
    metrics.DOWNLOADS.labels(status="ok").inc()
    audit("file_downloaded", file_id=meta.id, filename=meta.filename, sha256=meta.sha256, client_ip=ip)
    return FileResponse(
        path,
        filename=meta.filename,
        media_type=meta.content_type or "application/octet-stream",
        headers={"X-File-SHA256": meta.sha256},
    )


# ------------------------------------------------------------------ metrics
@app.get("/metrics", include_in_schema=False)
def prometheus_metrics():
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)
