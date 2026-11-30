"""Threat detection pipeline: known-bad hash list -> YARA rules -> ClamAV (clamd)."""
import logging
import socket
import struct
import time
from dataclasses import dataclass, field
from pathlib import Path

from . import metrics
from .config import Settings

log = logging.getLogger("sft.scanner")

try:
    import yara  # yara-python
except ImportError:  # pragma: no cover - only when the wheel is missing
    yara = None


@dataclass
class EngineResult:
    engine: str
    status: str          # clean | infected | error | skipped
    details: str = ""


@dataclass
class ScanReport:
    infected: bool
    status: str                      # clean | infected | error
    engine: str | None = None        # engine that flagged the file
    details: str = ""
    results: list = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "infected": self.infected,
            "status": self.status,
            "engine": self.engine,
            "details": self.details,
            "engines": [r.__dict__ for r in self.results],
        }


# ---------------------------------------------------------------- hash intel
def load_bad_hashes(path: Path) -> set[str]:
    if not path.exists():
        return set()
    hashes = set()
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip().lower()
        if len(line) == 64:
            hashes.add(line)
    return hashes


def check_hash(sha256: str, bad_hashes: set[str]) -> EngineResult:
    if sha256.lower() in bad_hashes:
        return EngineResult("hash", "infected", "sha256 matches known-bad hash list")
    return EngineResult("hash", "clean")


# ---------------------------------------------------------------- YARA
def compile_yara(rules_dir: Path):
    if yara is None:
        log.warning("yara-python not installed; YARA scanning disabled")
        return None
    files = {p.stem: str(p) for p in sorted(rules_dir.glob("*.yar"))} if rules_dir.exists() else {}
    if not files:
        log.warning("no YARA rules found in %s", rules_dir)
        return None
    return yara.compile(filepaths=files)


def scan_yara(path: Path, rules) -> EngineResult:
    if rules is None:
        return EngineResult("yara", "skipped", "no rules loaded")
    try:
        matches = rules.match(str(path), timeout=30)
    except Exception as exc:  # yara.Error, timeouts
        return EngineResult("yara", "error", str(exc))
    if matches:
        return EngineResult("yara", "infected", ", ".join(f"{m.namespace}:{m.rule}" for m in matches))
    return EngineResult("yara", "clean")


# ---------------------------------------------------------------- ClamAV
def _clamd_conn(settings: Settings) -> socket.socket:
    return socket.create_connection((settings.clamav_host, settings.clamav_port), timeout=settings.clamav_timeout)


def clamd_ping(settings: Settings) -> bool:
    try:
        with _clamd_conn(settings) as s:
            s.sendall(b"zPING\0")
            return s.recv(64).strip(b"\0").strip() == b"PONG"
    except OSError:
        return False


def scan_clamav(path: Path, settings: Settings) -> EngineResult:
    """Stream the file to clamd with the INSTREAM command."""
    if not settings.clamav_enabled:
        return EngineResult("clamav", "skipped", "disabled")
    try:
        with _clamd_conn(settings) as s, open(path, "rb") as fh:
            s.sendall(b"zINSTREAM\0")
            while chunk := fh.read(64 * 1024):
                s.sendall(struct.pack("!L", len(chunk)) + chunk)
            s.sendall(struct.pack("!L", 0))
            reply = b""
            while not reply.endswith(b"\0"):
                data = s.recv(4096)
                if not data:
                    break
                reply += data
    except OSError as exc:
        return EngineResult("clamav", "error", f"clamd unavailable: {exc}")

    text = reply.strip(b"\0").decode(errors="replace").strip()  # e.g. "stream: Eicar-Signature FOUND"
    if text.endswith("FOUND"):
        return EngineResult("clamav", "infected", text.removeprefix("stream:").removesuffix("FOUND").strip())
    if text.endswith("OK"):
        return EngineResult("clamav", "clean")
    return EngineResult("clamav", "error", text)


# ---------------------------------------------------------------- pipeline
class Scanner:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.reload()

    def reload(self) -> None:
        self.bad_hashes = load_bad_hashes(self.settings.bad_hashes_file)
        self.yara_rules = compile_yara(self.settings.yara_rules_dir)
        log.info("scanner ready: %d bad hashes, yara=%s, clamav=%s",
                 len(self.bad_hashes), self.yara_rules is not None, self.settings.clamav_enabled)

    def _timed(self, engine: str, fn, *args) -> EngineResult:
        start = time.perf_counter()
        result = fn(*args)
        metrics.SCAN_DURATION.labels(engine=engine).observe(time.perf_counter() - start)
        metrics.SCANNER_UP.labels(engine=engine).set(0 if result.status == "error" else 1)
        return result

    def scan(self, path: Path, sha256: str) -> ScanReport:
        results = [
            self._timed("hash", check_hash, sha256, self.bad_hashes),
            self._timed("yara", scan_yara, path, self.yara_rules),
            self._timed("clamav", scan_clamav, path, self.settings),
        ]
        for r in results:
            if r.status == "infected":
                metrics.THREATS.labels(engine=r.engine).inc()
        infected = [r for r in results if r.status == "infected"]
        errors = [r for r in results if r.status == "error"]
        if infected:
            return ScanReport(True, "infected", infected[0].engine,
                              "; ".join(f"{r.engine}: {r.details}" for r in infected), results)
        if errors:
            details = "; ".join(f"{r.engine}: {r.details}" for r in errors)
            # fail-closed treats an unscannable file as dangerous
            return ScanReport(self.settings.scan_fail_closed, "error",
                              errors[0].engine, details, results)
        return ScanReport(False, "clean", None, "", results)
