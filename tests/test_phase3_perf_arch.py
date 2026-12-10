import os
import sys
import threading
from unittest.mock import MagicMock
from PIL import Image

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from modules import crypto_tools, utils, osint, exploit_web


def test_stegano_hide_and_reveal_roundtrip_fast(tmp_path):
    cover_path = tmp_path / "cover.png"
    secret_path = tmp_path / "secret.bin"
    stego_path = tmp_path / "stego.png"
    revealed_path = tmp_path / "revealed.bin"

    Image.new("RGB", (400, 400), color=(120, 180, 220)).save(cover_path, "PNG")
    payload = b"BlackPyReconX-Secret-Payload-\x00\x01\xfe\xff" * 20
    secret_path.write_bytes(payload)

    hide_res = crypto_tools.stegano_hide_file(str(cover_path), str(secret_path), str(stego_path))
    assert "Succès" in hide_res

    reveal_res = crypto_tools.stegano_reveal_file(str(stego_path), str(revealed_path))
    assert "Succès" in reveal_res
    assert revealed_path.read_bytes() == payload


def test_stegano_reveal_plain_image_returns_no_data(tmp_path):
    plain_path = tmp_path / "plain.png"
    revealed_path = tmp_path / "out.bin"
    Image.new("RGB", (50, 50), color=(0, 0, 0)).save(plain_path, "PNG")

    res = crypto_tools.stegano_reveal_file(str(plain_path), str(revealed_path))
    assert "Aucune donnée cachée" in res
    assert not revealed_path.exists()


def test_create_session_dir_produces_unique_directories(tmp_path, monkeypatch):
    monkeypatch.setattr(utils, "OUTPUTS_BASE_DIR", str(tmp_path))
    d1 = utils.create_session_dir()
    d2 = utils.create_session_dir()
    assert d1 != d2
    assert os.path.isdir(d1)
    assert os.path.isdir(d2)


def test_osint_run_accepts_explicit_session_without_global(tmp_path, monkeypatch):
    monkeypatch.setattr(osint, "session", None)

    class FakeResp:
        def raise_for_status(self):
            return None

        def json(self):
            return {"status": "success", "query": "1.1.1.1", "country": "AU"}

    fake_session = MagicMock()
    fake_session.get.return_value = FakeResp()

    osint.run("1.1.1.1", str(tmp_path), req_session=fake_session)
    assert (tmp_path / "osint.txt").exists()


def test_exploit_web_sensitive_paths_is_thread_safe(tmp_path, monkeypatch):
    wl = tmp_path / "paths.txt"
    wl.write_text("admin\nlogin\n", encoding="utf-8")
    monkeypatch.setattr(utils, "load_config", lambda: {"wordlists": {"common_paths": str(wl)}})

    def make_session(hit_path):
        s = MagicMock()
        def fake_get(url, **kwargs):
            r = MagicMock()
            r.status_code = 200 if url.endswith(hit_path) else 404
            return r
        s.get.side_effect = fake_get
        return s

    res_a, res_b = {}, {}
    t1 = threading.Thread(target=exploit_web.find_sensitive_paths_parallel, args=("http://a.local/", make_session("admin"), res_a))
    t2 = threading.Thread(target=exploit_web.find_sensitive_paths_parallel, args=("http://b.local/", make_session("login"), res_b))
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    assert "http://a.local/admin" in res_a["sensitive_paths"]
    assert "http://b.local/login" not in res_a["sensitive_paths"]
    assert "http://b.local/login" in res_b["sensitive_paths"]
    assert "http://a.local/admin" not in res_b["sensitive_paths"]
