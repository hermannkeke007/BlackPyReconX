import io
import os
import sys
import time
import zipfile

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import app as web_app


def test_main_pages_render_200():
    client = web_app.app.test_client()
    for route in ('/', '/recon', '/web', '/exploit', '/wireless', '/utils', '/reports', '/config/report', '/config/global'):
        resp = client.get(route)
        assert resp.status_code == 200, f"Route {route} returned {resp.status_code}"


def test_dashboard_stats_endpoint(tmp_path, monkeypatch):
    outputs_dir = tmp_path / "outputs"
    session_dir = outputs_dir / "session_20260101_000000_abc"
    session_dir.mkdir(parents=True)
    (outputs_dir / "rapport_test_2026.txt").write_text("demo", encoding="utf-8")
    (session_dir / "osint.txt").write_text("osint demo", encoding="utf-8")

    monkeypatch.setattr(web_app, "OUTPUTS_DIR", str(outputs_dir))
    monkeypatch.setenv("SHODAN_API_KEY", "abc123")

    client = web_app.app.test_client()
    resp = client.get("/api/dashboard/stats")
    assert resp.status_code == 200
    data = resp.get_json()
    assert data["total_sessions"] == 1
    assert data["total_reports"] == 2
    assert data["api_keys"]["shodan"] is True
    assert len(data["recent_reports"]) == 2


def test_reports_details_and_bulk_zip_download(tmp_path, monkeypatch):
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir()
    (outputs_dir / "rapport_a.txt").write_text("hello A", encoding="utf-8")
    (outputs_dir / "rapport_b.html").write_text("<h1>B</h1>", encoding="utf-8")

    monkeypatch.setattr(web_app, "OUTPUTS_DIR", str(outputs_dir))
    client = web_app.app.test_client()

    # Detailed listing
    resp = client.get("/api/reports?details=1")
    assert resp.status_code == 200
    items = resp.get_json()
    assert len(items) == 2
    assert all("ext" in i and "size" in i and "modified" in i for i in items)

    # Bulk ZIP download
    zip_resp = client.post(
        "/api/reports/bulk_download",
        json={"filenames": ["rapport_a.txt", "rapport_b.html"]},
    )
    assert zip_resp.status_code == 200
    assert zip_resp.mimetype == "application/zip"

    with zipfile.ZipFile(io.BytesIO(zip_resp.data), "r") as zf:
        names = set(zf.namelist())
        assert names == {"rapport_a.txt", "rapport_b.html"}
        assert zf.read("rapport_a.txt") == b"hello A"

    # Traversal attempt rejected
    bad_resp = client.post(
        "/api/reports/bulk_download",
        json={"filenames": ["../secret.txt"]},
    )
    assert bad_resp.status_code == 403


def test_async_job_lifecycle(tmp_path, monkeypatch):
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir()
    monkeypatch.setattr(web_app, "OUTPUTS_DIR", str(outputs_dir))
    monkeypatch.setattr(web_app.utils, "OUTPUTS_BASE_DIR", str(outputs_dir))
    monkeypatch.setattr(web_app.reporting, "OUTPUTS_DIR", str(outputs_dir))

    def fake_osint_run(target, session_dir, geo_flag=False, req_session=None):
        with open(os.path.join(session_dir, "osint.txt"), "w", encoding="utf-8") as f:
            f.write(f"[+] Fake OSINT for {target}\n")

    monkeypatch.setattr(web_app.osint, "run", fake_osint_run)

    client = web_app.app.test_client()

    # Invalid module rejected
    bad = client.post("/api/jobs/start", json={"module": "unknown", "target": "example.com"})
    assert bad.status_code == 400

    # Valid job starts and completes
    start_resp = client.post("/api/jobs/start", json={"module": "osint", "target": "example.com"})
    assert start_resp.status_code == 202
    job_id = start_resp.get_json()["job_id"]

    job = None
    for _ in range(40):
        status_resp = client.get(f"/api/jobs/{job_id}")
        assert status_resp.status_code == 200
        job = status_resp.get_json()
        if job["status"] in ("completed", "failed"):
            break
        time.sleep(0.1)

    assert job is not None
    assert job["status"] == "completed"
    assert "Fake OSINT for example.com" in job["output"]
    assert job["txt_file"].endswith(".txt")
    assert job["pdf_file"].endswith(".pdf")
    assert job["html_file"].endswith(".html")


def test_full_automated_audit_with_tor_and_report_delete(tmp_path, monkeypatch):
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir()
    monkeypatch.setattr(web_app, "OUTPUTS_DIR", str(outputs_dir))
    monkeypatch.setattr(web_app.utils, "OUTPUTS_BASE_DIR", str(outputs_dir))
    monkeypatch.setattr(web_app.reporting, "OUTPUTS_DIR", str(outputs_dir))

    seen = {"tor_flags": []}

    def fake_get_session(force_tor=None):
        seen["tor_flags"].append(force_tor)
        return object()

    def fake_osint(target, session_dir, geo_flag=False, req_session=None):
        with open(os.path.join(session_dir, "osint.txt"), "w", encoding="utf-8") as f:
            f.write(f"[+] OSINT OK {target}\n")

    def fake_scan(target, session_dir, use_tor=False):
        seen["tor_flags"].append(use_tor)
        with open(os.path.join(session_dir, "scan_results.txt"), "w", encoding="utf-8") as f:
            f.write("Port 80/tcp : OUVERT\n")

    def fake_web(target, session_dir, req_session=None):
        with open(os.path.join(session_dir, "web_vulns.txt"), "w", encoding="utf-8") as f:
            f.write("[+] Web audit OK\n")

    monkeypatch.setattr(web_app.utils, "get_requests_session", fake_get_session)
    monkeypatch.setattr(web_app.osint, "run", fake_osint)
    monkeypatch.setattr(web_app.scanner, "run", fake_scan)
    monkeypatch.setattr(web_app.exploit_web, "run", fake_web)

    client = web_app.app.test_client()
    start_resp = client.post(
        "/api/jobs/start",
        json={"module": "full", "target": "example.com", "use_tor": True},
    )
    assert start_resp.status_code == 202
    job_id = start_resp.get_json()["job_id"]

    job = None
    for _ in range(40):
        r = client.get(f"/api/jobs/{job_id}")
        job = r.get_json()
        if job["status"] in ("completed", "failed"):
            break
        time.sleep(0.1)

    assert job["status"] == "completed"
    assert job["use_tor"] is True
    assert seen["tor_flags"] == [True, True]
    assert "RECONNAISSANCE OSINT" in job["output"]
    assert "SCAN DE PORTS" in job["output"]
    assert "ANALYSE WEB" in job["output"]

    # Delete generated TXT report via API
    del_resp = client.post("/api/report/delete", json={"filenames": [job["txt_file"]]})
    assert del_resp.status_code == 200
    assert not (outputs_dir / job["txt_file"]).exists()
