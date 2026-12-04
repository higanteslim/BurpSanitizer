import unittest
import base64
import tempfile
from pathlib import Path

from sanitizer import sanitize_http, sanitize_url
from cli import process_xml


class TestSanitizer(unittest.TestCase):

    def test_cookie(self):
        raw = "GET / HTTP/1.1\r\nCookie: fake_secret\r\n\r\n"
        self.assertNotIn("fake_secret", sanitize_http(raw))

    def test_authorization(self):
        raw = "GET / HTTP/1.1\r\nAuthorization: Bearer fake123\r\n\r\n"
        self.assertNotIn("fake123", sanitize_http(raw))

    def test_api_key(self):
        raw = "GET / HTTP/1.1\r\nX-API-Key: fakekey123\r\n\r\n"
        self.assertNotIn("fakekey123", sanitize_http(raw))

    def test_url_token(self):
        result = sanitize_url("/login?token=fake123")
        self.assertNotIn("fake123", result)

    def test_password(self):
        result = sanitize_url("/login?password=fakepass")
        self.assertNotIn("fakepass", result)

    def test_normal_parameter(self):
        result = sanitize_url("/search?q=python")
        self.assertEqual(result, "/search?q=python")

    def test_body_removal(self):
        raw = "POST / HTTP/1.1\r\n\r\npassword=fakepass"
        result = sanitize_http(raw)
        self.assertNotIn("fakepass", result)
        self.assertIn("[BODY OMITTED]", result)

    def test_response_cookie(self):
        raw = "HTTP/1.1 200 OK\r\nSet-Cookie: session=fake123\r\n\r\n"
        self.assertNotIn("fake123", sanitize_http(raw))

    def test_url_credentials(self):
        result = sanitize_url(
            "https://user:fakepass@example.com/"
        )
        self.assertNotIn("fakepass", result)

    def test_case_insensitive(self):
        raw = "GET / HTTP/1.1\r\naUtHoRiZaTiOn: fake123\r\n\r\n"
        self.assertNotIn("fake123", sanitize_http(raw))

    def test_xml_import(self):
        raw = "GET / HTTP/1.1\r\nCookie: fake123\r\n\r\n"
        encoded = base64.b64encode(raw.encode()).decode()

        with tempfile.TemporaryDirectory() as folder:
            source = Path(folder) / "sample.xml"
            output = Path(folder) / "output"

            source.write_text(
                f'<items><item><request base64="true">'
                f'{encoded}</request></item></items>',
                encoding="utf-8"
            )

            self.assertEqual(process_xml(source, output), 1)

            result = (output / "0001-request.http").read_text()
            self.assertNotIn("fake123", result)


if __name__ == "__main__":
    unittest.main()
