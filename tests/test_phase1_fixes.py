import os
import sys
from unittest.mock import MagicMock

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from modules import reporting, wireless, sniffer, osint


def test_sanitize_filename_handles_none_and_special_chars():
    assert reporting.sanitize_filename(None) == "global"
    assert reporting.sanitize_filename("") == "global"
    assert reporting.sanitize_filename("https://exemple.com/test?a=1") == "httpsexemple.comtesta1"


def test_markdown_to_html_multiple_bold_and_escapes_xss():
    raw = "Risque **Élevé** sur **<script>alert(1)</script>**"
    result = reporting.markdown_to_html(raw)
    assert "<b>Élevé</b>" in result
    assert "<script>" not in result
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in result


def test_reporting_run_generates_files_and_escapes_html(tmp_path, monkeypatch):
    outputs_dir = tmp_path / "outputs"
    session_dir = outputs_dir / "session_test"
    session_dir.mkdir(parents=True)
    (session_dir / "scan_results.txt").write_text("Port 80/tcp : OUVERT | <script>alert('xss')</script>", encoding="utf-8")

    monkeypatch.setattr(reporting, "OUTPUTS_DIR", str(outputs_dir))

    txt_file, pdf_file, html_file = reporting.run(None, str(session_dir))

    assert (outputs_dir / txt_file).exists()
    assert (outputs_dir / pdf_file).exists()
    assert (outputs_dir / html_file).exists()

    html_content = (outputs_dir / html_file).read_text(encoding="utf-8")
    assert "<script>alert('xss')</script>" not in html_content
    assert "&lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;" in html_content or "&lt;script&gt;" in html_content


def test_wireless_list_interfaces_no_name_error(monkeypatch):
    monkeypatch.setattr(wireless.sys, "platform", "win32")
    assert wireless.list_interfaces() == []


def test_sniffer_stop_writes_session_file(tmp_path):
    sniffer.sniffer_state["running"] = False
    sniffer.sniffer_state["thread"] = None
    sniffer.sniffer_state["packets"] = ["Ether / IP / TCP 1.2.3.4:80"]
    sniffer.sniffer_state["raw_packets"] = []
    sniffer.sniffer_state["pcap_output"] = None

    result = sniffer.stop(session_dir=str(tmp_path))
    assert "sauvegardé" in result["message"]
    saved = tmp_path / "sniffer_results.txt"
    assert saved.exists()
    assert "1.2.3.4:80" in saved.read_text(encoding="utf-8")


def test_osint_run_uses_env_api_keys(tmp_path, monkeypatch):
    monkeypatch.setenv("SHODAN_API_KEY", "test_shodan_key")
    monkeypatch.setenv("ABUSEIPDB_API_KEY", "test_abuse_key")

    called_urls = []

    class FakeResponse:
        def raise_for_status(self):
            return None

        def json(self):
            return {"status": "success", "query": "8.8.8.8", "country": "US"}

    fake_session = MagicMock()

    def fake_get(url, **kwargs):
        called_urls.append((url, kwargs))
        return FakeResponse()

    fake_session.get.side_effect = fake_get
    monkeypatch.setattr(osint, "session", fake_session)

    osint.run("8.8.8.8", str(tmp_path))

    assert any("test_shodan_key" in url for url, _ in called_urls)
    assert any(kwargs.get("headers", {}).get("Key") == "test_abuse_key" for _, kwargs in called_urls)
    assert (tmp_path / "osint.txt").exists()
