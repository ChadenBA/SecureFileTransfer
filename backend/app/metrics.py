from prometheus_client import Counter, Gauge, Histogram

UPLOADS = Counter("sft_uploads_total", "Uploads by outcome", ["status"])  # clean|quarantined|rejected
UPLOAD_BYTES = Counter("sft_upload_bytes_total", "Bytes accepted by uploads")
DOWNLOADS = Counter("sft_downloads_total", "Downloads by outcome", ["status"])
THREATS = Counter("sft_threats_detected_total", "Threats detected by engine", ["engine"])
INTEGRITY_FAILURES = Counter("sft_integrity_failures_total", "Stored files whose hash no longer matches")
SCAN_DURATION = Histogram("sft_scan_duration_seconds", "Scan duration per engine", ["engine"])
SCANNER_UP = Gauge("sft_scanner_up", "1 if the scan engine answered on its last use", ["engine"])
FILES_STORED = Gauge("sft_files_stored", "Files in the database", ["quarantined"])

# Pre-create every label combination at 0 so that rate()/increase() alerts fire
# on the very first event (a series that appears with value 1 shows no increase).
for _engine in ("hash", "yara", "clamav"):
    THREATS.labels(engine=_engine)
    SCAN_DURATION.labels(engine=_engine)
for _status in ("clean", "quarantined", "rejected"):
    UPLOADS.labels(status=_status)
for _status in ("ok", "blocked", "integrity_failure", "not_found"):
    DOWNLOADS.labels(status=_status)
