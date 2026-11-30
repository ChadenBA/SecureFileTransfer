"""Structured JSON audit logging to stdout (collected by Vector and shipped to Loki)."""
import datetime
import json
import logging
import sys


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload = {
            "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "level": record.levelname.lower(),
            "logger": record.name,
            "msg": record.getMessage(),
        }
        payload.update(getattr(record, "fields", {}))
        return json.dumps(payload, default=str)


def setup_logging() -> None:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers[:] = [handler]
    root.setLevel(logging.INFO)


_audit = logging.getLogger("sft.audit")


def audit(event: str, level: int = logging.INFO, **fields) -> None:
    _audit.log(level, event, extra={"fields": {"event": event, "audit": True, **fields}})
