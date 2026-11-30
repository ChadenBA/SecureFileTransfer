import socket
import threading

from app.config import Settings
from app.scanner import Scanner, load_bad_hashes, scan_clamav
from app.storage import sanitize_filename


def test_sanitize_filename():
    assert sanitize_filename("../../x/y.txt") == "y.txt"
    assert sanitize_filename("..\\..\\win.ini") == "win.ini"
    assert sanitize_filename("a;rm -rf $(x).sh") == "a_rm -rf _(x).sh"
    assert sanitize_filename("") == "unnamed"
    assert sanitize_filename("...") == "unnamed"


def test_load_bad_hashes(tmp_path):
    f = tmp_path / "h.txt"
    f.write_text("# c\n" + "A" * 64 + "  # upper\nshort\n")
    assert load_bad_hashes(f) == {"a" * 64}


def _fake_clamd(reply: bytes):
    """Minimal clamd stand-in that answers one INSTREAM request."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)

    def serve():
        conn, _ = srv.accept()
        with conn:
            buf = b""
            while not buf.endswith(b"\0\0\0\0"):
                buf += conn.recv(65536)
            conn.sendall(reply)
        srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1]


def test_clamav_found(tmp_path):
    p = tmp_path / "f"
    p.write_bytes(b"data")
    port = _fake_clamd(b"stream: Eicar-Test-Signature FOUND\0")
    r = scan_clamav(p, Settings(clamav_host="127.0.0.1", clamav_port=port, clamav_enabled=True))
    assert r.status == "infected" and r.details == "Eicar-Test-Signature"


def test_clamav_ok(tmp_path):
    p = tmp_path / "f"
    p.write_bytes(b"data")
    port = _fake_clamd(b"stream: OK\0")
    r = scan_clamav(p, Settings(clamav_host="127.0.0.1", clamav_port=port, clamav_enabled=True))
    assert r.status == "clean"


def test_clamav_unavailable_fail_open_vs_closed(tmp_path):
    p = tmp_path / "f"
    p.write_bytes(b"benign")
    common = dict(clamav_host="127.0.0.1", clamav_port=1, clamav_enabled=True, clamav_timeout=1,
                  yara_rules_dir=tmp_path, bad_hashes_file=tmp_path / "none")
    open_report = Scanner(Settings(scan_fail_closed=False, **common)).scan(p, "0" * 64)
    assert open_report.status == "error" and open_report.infected is False
    closed_report = Scanner(Settings(scan_fail_closed=True, **common)).scan(p, "0" * 64)
    assert closed_report.infected is True
