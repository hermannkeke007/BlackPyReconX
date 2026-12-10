import os
import sys
import unittest
from unittest.mock import patch, MagicMock

# Si les dépendances tierces ne sont pas installées, mocker uniquement les manquantes
for mod in ['requests', 'dotenv', 'rich', 'rich.console', 'socks']:
    try:
        __import__(mod)
    except ImportError:
        sys.modules[mod] = MagicMock()

# Ajouter le chemin du projet au sys.path
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from modules import scanner

class TestScanner(unittest.TestCase):

    def test_parse_banner_text_http(self):
        raw_http = b"HTTP/1.1 200 OK\r\nServer: nginx/1.22.1\r\nContent-Type: text/html\r\n\r\n"
        banner = scanner.parse_banner_text(raw_http, 80)
        self.assertEqual(banner, "Server: nginx/1.22.1")

    def test_parse_banner_text_ssh(self):
        raw_ssh = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"
        banner = scanner.parse_banner_text(raw_ssh, 22)
        self.assertEqual(banner, "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1")

    def test_parse_banner_text_empty(self):
        banner = scanner.parse_banner_text(b"", 80)
        self.assertIn("aucune bannière explicite", banner.lower())

    @patch('modules.scanner.platform.system', return_value='Windows')
    @patch('modules.scanner.subprocess.run')
    def test_get_os_from_ttl_linux(self, mock_run, mock_system):
        mock_result = MagicMock()
        mock_result.stdout = b"Reply from 10.0.0.1: bytes=32 time=5ms TTL=64\r\n"
        mock_run.return_value = mock_result

        result = scanner.get_os_from_ttl('10.0.0.1')
        self.assertIn("Linux", result)
        self.assertIn("64", result)

    @patch('modules.scanner.platform.system', return_value='Windows')
    @patch('modules.scanner.subprocess.run')
    def test_get_os_from_ttl_windows(self, mock_run, mock_system):
        mock_result = MagicMock()
        mock_result.stdout = b"Reply from 192.168.1.10: bytes=32 time=1ms TTL=128\r\n"
        mock_run.return_value = mock_result

        result = scanner.get_os_from_ttl('192.168.1.10')
        self.assertIn("Windows", result)
        self.assertIn("128", result)

if __name__ == '__main__':
    unittest.main()
