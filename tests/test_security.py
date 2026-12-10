import io
import os
import sys
from types import SimpleNamespace

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

import app as web_app
from modules import telegram_bot


def _make_fake_update(chat_id):
    return SimpleNamespace(effective_chat=SimpleNamespace(id=chat_id))


def test_telegram_is_authorized_fail_closed_and_allowlist(monkeypatch):
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    assert telegram_bot.is_authorized(_make_fake_update(12345)) is False

    monkeypatch.setenv("TELEGRAM_CHAT_ID", "12345, 67890")
    assert telegram_bot.is_authorized(_make_fake_update(12345)) is True
    assert telegram_bot.is_authorized(_make_fake_update("67890")) is True
    assert telegram_bot.is_authorized(_make_fake_update(99999)) is False


def test_flask_security_headers():
    client = web_app.app.test_client()
    resp = client.get("/")
    assert resp.status_code == 200
    assert resp.headers.get("X-Content-Type-Options") == "nosniff"
    assert resp.headers.get("X-Frame-Options") == "SAMEORIGIN"
    assert resp.headers.get("Referrer-Policy") == "strict-origin-when-cross-origin"
    assert "Permissions-Policy" in resp.headers


def test_flask_csrf_blocks_cross_origin_post():
    client = web_app.app.test_client()
    resp = client.post(
        "/api/report/delete",
        json={"filenames": ["test.txt"]},
        headers={"Origin": "https://evil.example"},
    )
    assert resp.status_code == 403


def test_flask_logo_upload_rejects_svg_and_html():
    client = web_app.app.test_client()
    for bad_name in ("evil.svg", "evil.html"):
        resp = client.post(
            "/config/report",
            data={"logo": (io.BytesIO(b"<svg onload=alert(1)>"), bad_name)},
            content_type="multipart/form-data",
        )
        assert resp.status_code == 400


def test_flask_delete_report_blocks_traversal_and_root(tmp_path, monkeypatch):
    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir()
    sibling_dir = tmp_path / "outputs_backup"
    sibling_dir.mkdir()
    sibling_file = sibling_dir / "keep.txt"
    sibling_file.write_text("do not delete", encoding="utf-8")

    monkeypatch.setattr(web_app, "OUTPUTS_DIR", str(outputs_dir))
    client = web_app.app.test_client()

    resp = client.post(
        "/api/report/delete",
        json={"filenames": [".", "../outputs_backup/keep.txt"]},
    )
    assert resp.status_code == 500
    assert sibling_file.exists()
    assert outputs_dir.exists()


def test_flask_global_config_rejects_wordlist_traversal():
    client = web_app.app.test_client()
    resp = client.post(
        "/config/global",
        data={"wordlist_passwords": "../../outside_project.txt"},
    )
    assert resp.status_code == 400


def test_flask_malformed_json_returns_400_not_500():
    client = web_app.app.test_client()
    resp = client.post("/api/report/delete", data="not-json", content_type="application/json")
    assert resp.status_code == 400


def test_wireless_interface_validation_blocks_option_injection():
    client = web_app.app.test_client()
    for bad_iface in ("--help", "-i", "wlan0;id", "wlan0 mon", "../etc"):
        resp = client.post("/api/wireless/monitor_start", json={"iface": bad_iface})
        assert resp.status_code == 400


def test_csp_header_and_optional_web_auth(monkeypatch):
    client = web_app.app.test_client()
    resp = client.get("/")
    assert "Content-Security-Policy" in resp.headers
    assert "object-src 'none'" in resp.headers["Content-Security-Policy"]

    monkeypatch.setenv("WEB_AUTH_USER", "auditor")
    monkeypatch.setenv("WEB_AUTH_PASSWORD", "s3cr3t!")

    unauth = client.get("/")
    assert unauth.status_code == 401

    import base64
    token = base64.b64encode(b"auditor:s3cr3t!").decode("ascii")
    auth_ok = client.get("/", headers={"Authorization": f"Basic {token}"})
    assert auth_ok.status_code == 200


def test_stegano_endpoints_leave_no_temp_files(tmp_path, monkeypatch):
    from PIL import Image

    outputs_dir = tmp_path / "outputs"
    outputs_dir.mkdir()
    monkeypatch.setattr(web_app, "OUTPUTS_DIR", str(outputs_dir))

    img_buf = io.BytesIO()
    Image.new("RGB", (40, 40), color=(10, 20, 30)).save(img_buf, "PNG")
    img_buf.seek(0)

    client = web_app.app.test_client()
    hide_resp = client.post(
        "/stegano/hide",
        data={
            "image": (img_buf, "cover.png"),
            "secret": (io.BytesIO(b"top-secret"), "secret.txt"),
        },
        content_type="multipart/form-data",
    )
    assert hide_resp.status_code == 200
    assert list(outputs_dir.iterdir()) == []

    reveal_resp = client.post(
        "/stegano/reveal",
        data={"image": (io.BytesIO(hide_resp.data), "stego.png")},
        content_type="multipart/form-data",
    )
    assert reveal_resp.status_code == 200
    assert reveal_resp.data == b"top-secret"
    assert list(outputs_dir.iterdir()) == []
