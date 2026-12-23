import re
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

from honeygrid.server.listener import app

BROWSER = {"accept": "text/html,application/xhtml+xml"}
TEMPLATES = Path(__file__).resolve().parent.parent / "honeygrid" / "server" / "templates"


class PublicPagesTest(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app, follow_redirects=False)

    def test_demo_opens_without_an_account(self):
        res = self.client.get("/demo", headers=BROWSER)
        self.assertEqual(res.status_code, 200)
        # The API stand-in has to be in place before the console's own script runs
        self.assertLess(res.text.index("/ui/demo.js"), res.text.index("function refreshData"))
        self.assertNotIn("{{", res.text)

    def test_demo_does_not_open_the_real_console_or_api(self):
        self.client.get("/demo", headers=BROWSER)
        self.assertEqual(self.client.get("/dashboard", headers=BROWSER).headers["location"], "/login")
        for path in ("/api/incidents", "/api/tokens", "/api/stats", "/api/safelist"):
            self.assertEqual(self.client.get(path).status_code, 401, path)

    def test_real_console_never_loads_sample_data(self):
        self.assertNotIn("demo.js", (TEMPLATES / "dashboard.html").read_text(encoding="utf-8"))

    def test_public_pages_do_not_reveal_callback_urls(self):
        for path in ("/", "/demo", "/ui/demo.js", "/login", "/robots.txt", "/missing"):
            text = self.client.get(path, headers=BROWSER).text
            self.assertNotRegex(text, r"/t/|/api/v1/auth", path)

    def test_sample_addresses_are_reserved_for_documentation(self):
        ips = set(re.findall(r"'(\d+\.\d+\.\d+\.\d+)'", (TEMPLATES / "demo.js").read_text(encoding="utf-8")))
        ips -= {"192.168.1.24"}  # a sample LAN address
        self.assertTrue(ips)
        for ip in ips:
            self.assertRegex(ip, r"^(192\.0\.2|198\.51\.100|203\.0\.113)\.")

    def test_api_schema_is_not_published(self):
        for path in ("/docs", "/redoc", "/openapi.json"):
            self.assertEqual(self.client.get(path).status_code, 404, path)

    def test_missing_pages_are_html_for_people_and_json_for_clients(self):
        page = self.client.get("/missing", headers=BROWSER)
        self.assertEqual(page.status_code, 404)
        self.assertIn("text/html", page.headers["content-type"])
        for path, headers in (("/missing", {}), ("/api/missing", BROWSER)):
            res = self.client.get(path, headers=headers)
            self.assertEqual((res.status_code, res.json()), (404, {"detail": "Not Found"}))

    def test_brand_assets_are_served(self):
        for path, kind in (("/ui/logo.svg", "image/svg+xml"), ("/favicon.ico", "image/x-icon"), ("/ui/preview.png", "image/png")):
            res = self.client.get(path)
            self.assertEqual((res.status_code, res.headers["content-type"]), (200, kind), path)

    def test_link_preview_bots_get_the_page_and_its_card(self):
        for accept in ("*/*", ""):
            for path in ("/", "/demo"):
                res = self.client.get(path, headers={"accept": accept, "user-agent": "Discordbot/2.0"})
                self.assertIn('property="og:image"', res.text, (path, accept))
        self.assertEqual(self.client.get("/", headers={"accept": "application/json"}).json()["status"], "active")

    def test_decoy_page_carries_no_branding(self):
        res = self.client.get("/t/ref_unknown", headers=BROWSER)
        self.assertEqual(res.status_code, 401)
        self.assertNotRegex(res.text.lower(), r"honeygrid|/ui/|sentinel")


if __name__ == "__main__":
    unittest.main()
