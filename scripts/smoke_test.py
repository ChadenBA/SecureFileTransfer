#!/usr/bin/env python3
"""End-to-end smoke test for the running docker compose stack (stdlib only).

    python3 scripts/smoke_test.py            # app + scanners + monitoring
    python3 scripts/smoke_test.py --falco    # also trigger and verify a Falco alert
"""
import argparse
import base64
import hashlib
import io
import json
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

APP = "http://localhost:3000/api"   # through the Next.js proxy, like the browser
PROM = "http://localhost:9090"
LOKI = "http://localhost:3100"
GRAFANA = "http://localhost:3001"
GRAFANA_AUTH = "Basic " + base64.b64encode(b"admin:admin").decode()
EICAR = rb"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"

results = []


def check(name, cond, info=""):
    cond = bool(cond)
    results.append(cond)
    print(f"  [{'PASS' if cond else 'FAIL'}] {name}" + (f"  ({info})" if info and not cond else ""))
    return cond


def http(method, url, body=None, headers=None):
    req = urllib.request.Request(url, data=body, method=method, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=90) as r:
            return r.status, r.read(), dict(r.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(), dict(e.headers)


def jget(url, headers=None):
    status, body, _ = http("GET", url, headers=headers)
    return status, json.loads(body or b"null")


def upload(name, data, expected_sha256=None):
    boundary = uuid.uuid4().hex
    parts = [f'--{boundary}\r\nContent-Disposition: form-data; name="file"; filename="{name}"\r\n'
             f"Content-Type: application/octet-stream\r\n\r\n".encode() + data + b"\r\n"]
    if expected_sha256:
        parts.append(f'--{boundary}\r\nContent-Disposition: form-data; name="expected_sha256"\r\n\r\n'
                     f"{expected_sha256}\r\n".encode())
    body = b"".join(parts) + f"--{boundary}--\r\n".encode()
    status, resp, _ = http("POST", f"{APP}/upload", body, {"Content-Type": f"multipart/form-data; boundary={boundary}"})
    return status, json.loads(resp)


def engines(resp):
    return {e["engine"]: e["status"] for e in resp.get("scan", {}).get("engines", [])}


def zipped_eicar():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("readme.txt", EICAR)
    return buf.getvalue()


def prom_value(query):
    _, r = jget(f"{PROM}/api/v1/query?" + urllib.parse.urlencode({"query": query}))
    res = r["data"]["result"]
    return float(res[0]["value"][1]) if res else 0.0


def loki_lines(query, since_s=900):
    params = urllib.parse.urlencode({"query": query, "start": str(int((time.time() - since_s) * 1e9)), "limit": 500})
    _, r = jget(f"{LOKI}/loki/api/v1/query_range?{params}")
    return [v[1] for s in r["data"]["result"] for v in s["values"]]


def wait_for(fn, timeout=60, interval=3):
    end = time.time() + timeout
    while time.time() < end:
        if v := fn():
            return v
        time.sleep(interval)
    return fn()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--falco", action="store_true", help="also test Falco runtime detection")
    args = ap.parse_args()

    print("\n== Health")
    s, ready = jget(f"{APP}/ready")
    check("backend ready via frontend proxy", s == 200, ready)
    check("database (PostgreSQL) reachable", ready.get("checks", {}).get("database") is True)
    check("YARA rules loaded", ready.get("checks", {}).get("yara") is True)
    check("ClamAV daemon reachable", ready.get("checks", {}).get("clamav") is True, ready)
    s, body, _ = http("GET", "http://localhost:3000/")
    check("frontend serves UI", s == 200 and b"Secure File Transfer" in body)

    print("\n== Upload / download / metadata")
    data = f"quarterly report {uuid.uuid4()}\n".encode() * 50
    digest = hashlib.sha256(data).hexdigest()
    s, up = upload("report.txt", data, expected_sha256=digest)
    check("clean upload accepted (201)", s == 201, up)
    check("all engines report clean", engines(up) == {"hash": "clean", "yara": "clean", "clamav": "clean"}, engines(up))
    check("sha256 recorded", up.get("sha256") == digest)
    s, files = jget(f"{APP}/files")
    check("file listed with metadata", any(f["id"] == up["id"] and f["size"] == len(data) for f in files))
    s, content, headers = http("GET", f"{APP}/download/{up['id']}")
    check("download returns identical bytes", s == 200 and content == data)
    check("download carries X-File-SHA256", headers.get("x-file-sha256") == digest)
    s, v = jget(f"{APP}/files/{up['id']}")
    check("download counter incremented", v.get("download_count") == 1)

    print("\n== Integrity verification")
    s, bad = upload("report.txt", data, expected_sha256="0" * 64)
    check("transfer with wrong expected hash rejected (400)", s == 400, bad)
    s, tup = upload("contract.txt", b"original terms\n")
    # tamper with the stored file directly in the volume
    # (simulates a data-at-rest attack)
    subprocess.run(["docker", "compose", "exec", "-T", "backend", "python", "-c",
                    "import sqlalchemy as s,os;e=s.create_engine(os.environ['DATABASE_URL']);"
                    f"n=e.connect().execute(s.text('select stored_name from files where id={tup['id']}')).scalar();"
                    "open('/data/files/'+n,'ab').write(b'evil')"], check=True, capture_output=True)
    _, ver, _ = http("POST", f"{APP}/files/{tup['id']}/verify")
    check("verify endpoint detects tampering", json.loads(ver).get("intact") is False)
    s, _, _ = http("GET", f"{APP}/download/{tup['id']}")
    check("tampered file download refused (409)", s == 409)

    print("\n== Threat detection")
    s, r = upload("eicar.com", EICAR)
    e = engines(r)
    check("EICAR quarantined", r.get("quarantined") is True, r)
    check("  flagged by hash blocklist", e.get("hash") == "infected", e)
    check("  flagged by YARA", e.get("yara") == "infected", e)
    check("  flagged by ClamAV", e.get("clamav") == "infected", e)
    s, _, _ = http("GET", f"{APP}/download/{r['id']}")
    check("quarantined file download blocked (403)", s == 403)

    s, r = upload("invoice.zip", zipped_eicar())
    e = engines(r)
    check("zipped EICAR caught by ClamAV only (archive scanning)",
          r.get("quarantined") and e == {"hash": "clean", "yara": "clean", "clamav": "infected"}, e)

    s, r = upload("avatar.php", b"<?php @eval(base64_decode($_POST['x'])); ?>")
    check("PHP webshell caught by YARA", r.get("quarantined") and r.get("scan_engine") == "yara", r)

    s, r = upload("../../../../etc/cron.d/backdoor", b"* * * * * root id\n")
    check("path traversal filename sanitized", s == 201 and r.get("filename") == "backdoor", r)

    print("\n== Prometheus metrics & alerts")
    time.sleep(1)
    _, targets = jget(f"{PROM}/api/v1/targets")
    up_jobs = {t["labels"]["job"]: t["health"] for t in targets["data"]["activeTargets"]}
    check("Prometheus scraping backend", wait_for(lambda: jget(f"{PROM}/api/v1/targets")[1] and
          any(t["labels"]["job"] == "sft-backend" and t["health"] == "up"
              for t in jget(f"{PROM}/api/v1/targets")[1]["data"]["activeTargets"]), 40), up_jobs)
    check("threat counter visible in Prometheus",
          wait_for(lambda: prom_value('sum(sft_threats_detected_total)') >= 5, 45))
    check("integrity failure counter visible",
          wait_for(lambda: prom_value('sum(sft_integrity_failures_total)') >= 2, 30))
    _, rules = jget(f"{PROM}/api/v1/rules")
    names = {r["name"] for g in rules["data"]["groups"] for r in g["rules"]}
    check("Prometheus alert rules loaded", {"MalwareUploadDetected", "FileIntegrityFailure"} <= names, names)
    check("MalwareUploadDetected alert firing", wait_for(lambda: any(
        a["labels"]["alertname"] == "MalwareUploadDetected"
        for a in jget(f"{PROM}/api/v1/alerts")[1]["data"]["alerts"]), 45))

    print("\n== Centralized logging (Vector -> Loki)")
    lines = wait_for(lambda: loki_lines('{service="backend", audit="true"} |= "threat_detected"'), 60)
    check("threat_detected audit events in Loki", len(lines) >= 3, len(lines))
    lines = loki_lines('{service="backend", audit="true"} |= "integrity_failure"')
    check("integrity_failure audit events in Loki", len(lines) >= 1)

    print("\n== Grafana")
    hdr = {"Authorization": GRAFANA_AUTH}
    s, ds = jget(f"{GRAFANA}/api/datasources", hdr)
    check("Prometheus + Loki datasources provisioned", {d["uid"] for d in ds} >= {"prometheus", "loki"}, ds)
    s, dash = jget(f"{GRAFANA}/api/dashboards/uid/sft-security", hdr)
    check("security dashboard provisioned", s == 200 and len(dash["dashboard"]["panels"]) > 10)
    s, alert_rules = jget(f"{GRAFANA}/api/v1/provisioning/alert-rules", hdr)
    check("Grafana alert rules provisioned", s == 200 and len(alert_rules) == 3, alert_rules)
    s, q = jget(f"{GRAFANA}/api/datasources/proxy/uid/prometheus/api/v1/query?query=sum(sft_threats_detected_total)", hdr)
    check("Grafana can query Prometheus data", s == 200 and q["data"]["result"], q)

    if args.falco:
        print("\n== Falco runtime detection")
        subprocess.run(["docker", "compose", "exec", "-T", "-u", "0", "backend", "sh", "-c", "echo pwned"],
                       capture_output=True)
        found = wait_for(lambda: loki_lines('{rule="SFT Shell Spawned in App Container"}', 300), 60)
        check("Falco alert for shell in backend reached Loki", bool(found))
        check("Falco event counted in Prometheus", wait_for(lambda: prom_value(
            'sum(falcosecurity_falcosidekick_falco_events_total{rule="SFT Shell Spawned in App Container"})') > 0, 60))

    passed, total = sum(results), len(results)
    print(f"\n{passed}/{total} checks passed")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
