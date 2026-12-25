import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path


class SavedResponseTests(unittest.TestCase):
    def test_only_final_response_is_audited(self):
        response_blocks = (
            "HTTP/1.1 200 Connection established\r\n\r\n"
            "HTTP/1.1 302 Found\r\n"
            "Content-Security-Policy: frame-ancestors 'none'\r\n"
            "Set-Cookie: redirect=example\r\n\r\n"
            "HTTP/2 200\r\n"
            "X-Content-Type-Options: nosniff\r\n"
            "X-Frame-Options: DENY\r\n"
            "Strict-Transport-Security: max-age=31536000\r\n"
        )
        for encoding in ("utf-8", "utf-8-sig"):
            with self.subTest(encoding=encoding), tempfile.TemporaryDirectory() as directory:
                headers = Path(directory) / "headers.txt"
                headers.write_bytes(response_blocks.encode(encoding))
                result = subprocess.run(
                    [
                        sys.executable,
                        str(Path(__file__).with_name("site_audit.py")),
                        "--headers",
                        str(headers),
                        "--https",
                        "--json",
                    ],
                    capture_output=True,
                    text=True,
                )

                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(
                    [finding["rule"] for finding in json.loads(result.stdout)],
                    ["CSP_MISSING"],
                )
