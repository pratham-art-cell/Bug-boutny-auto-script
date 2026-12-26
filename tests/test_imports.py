"""Starting from recorded traffic. Parser checks for HAR, Burp Suite XML,
Postman and raw requests, then one scan whose only input is those files
(crawling off): each recorded request must be tested like a crawled one."""

# Recorded request examples are synthetic. Real exports can contain credentials and
# should stay out of version control.
import base64
import json
import unittest

from bbscan.importers import (detect_format, iter_burp, iter_har, iter_postman,
                              parse_raw_request)
from tests.helpers import must
from tests.support import App, scan, tempdir


def write_recordings(base, wd):
    """One request per format, each to an endpoint the crawler is not given."""
    host = base.split("//", 1)[1]
    port = host.rsplit(":", 1)[1]
    raw = wd / "item.req"
    raw.write_bytes(f"GET /item?id=1 HTTP/1.1\r\nHost: {host}\r\nAccept: */*\r\n\r\n".encode())
    har = wd / "session.har"
    har.write_text(json.dumps({"log": {"version": "1.2", "entries": [
        {"request": {"method": "GET", "url": f"{base}/search?q=test",
                     "headers": [{"name": "Accept", "value": "text/html"}]},
         "response": {"status": 200, "content": {"size": 40, "mimeType": "text/html",
                                                 "text": "<html>" + "x" * 30 + "</html>"}}},
        {"request": {"method": "GET", "url": f"{base}/static/logo.png", "headers": []},
         "response": {"status": 200, "content": {"size": 5, "mimeType": "image/png"}}}]}}),
        encoding="utf-8")
    xml_body = '<?xml version="1.0"?><item><name>lamp</name></item>'
    burp_req = (f"POST /api/xml HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/xml\r\n"
                f"Content-Length: {len(xml_body)}\r\n\r\n{xml_body}")
    burp = wd / "burp.xml"
    burp.write_text(
        '<?xml version="1.0"?>\n<items burpVersion="2024.1" exportTime="Mon Jan 01 2024">'
        f'<item><url><![CDATA[{base}/api/xml]]></url><host ip="127.0.0.1">127.0.0.1</host>'
        f'<port>{port}</port><protocol>http</protocol><method><![CDATA[POST]]></method>'
        '<path><![CDATA[/api/xml]]></path><request base64="true"><![CDATA['
        f'{base64.b64encode(burp_req.encode()).decode()}]]></request><status>200</status>'
        '<mimetype>XML</mimetype></item></items>', encoding="utf-8")
    postman = wd / "shop.postman_collection.json"
    postman.write_text(json.dumps({
        "info": {"_postman_id": "1", "name": "shop", "schema":
                 "https://schema.getpostman.com/json/collection/v2.1.0/collection.json"},
        "variable": [{"key": "baseUrl", "value": base}],
        "item": [{"name": "items", "item": [{"name": "create", "request": {
            "method": "POST", "header": [{"key": "Content-Type", "value": "application/json"}],
            "body": {"mode": "raw", "raw": "{\"name\": \"lamp\"}",
                     "options": {"raw": {"language": "json"}}},
            "url": {"raw": "{{baseUrl}}/api/items", "host": ["{{baseUrl}}"],
                    "path": ["api", "items"]}}}]}]}), encoding="utf-8")
    return {"raw": raw, "har": har, "burp": burp, "postman": postman}


class Parsers(unittest.TestCase):
    """Reading recorded requests, without sending any."""
    def setUp(self):
        """One recording in each format."""
        self.files = write_recordings("http://127.0.0.1:8899", tempdir(self))

    def test_formats_are_detected(self):
        """By the content, not by the file name."""
        for fmt, path in self.files.items():
            self.assertEqual(detect_format(path), fmt, path.name)

    def test_raw_request_variants(self):
        """Line ends of Unix and Windows, short and complete addresses."""
        lf = parse_raw_request(b"POST /api/x?a=1 HTTP/1.1\nHost: h.test\nContent-Type: "
                               b"application/json\n\n{\"k\": 1}", scheme="http")
        self.assertEqual(lf, ("POST", "http://h.test/api/x?a=1",
                              {"Host": "h.test", "Content-Type": "application/json"},
                              '{"k": 1}', "application/json"))
        absolute = must(parse_raw_request("GET https://h.test/p HTTP/1.1\r\n\r\n"))
        self.assertEqual(absolute[1], "https://h.test/p")
        self.assertIsNone(parse_raw_request("not a request"))

    def test_har_keeps_requests_and_skips_static_files(self):
        """Pictures and style sheets are no test targets."""
        got = list(iter_har(self.files["har"]))
        self.assertEqual([(m, u) for m, u, *_ in got],
                         [("GET", "http://127.0.0.1:8899/search?q=test")])

    def test_burp_export_is_decoded(self):
        """Burp stores requests as base64."""
        (method, url, _, body, ctype), = iter_burp(self.files["burp"])
        self.assertEqual((method, url, ctype), ("POST", "http://127.0.0.1:8899/api/xml",
                                                "application/xml"))
        self.assertIn("<name>lamp</name>", must(body))

    def test_postman_variables_environment_folders_and_auth(self):
        """Variables of the environment are used, switched-off ones are not, and the login of the
        collection applies to all requests."""
        d = tempdir(self)
        coll = d / "c.json"
        coll.write_text(json.dumps({
            "info": {"schema": "https://schema.getpostman.com/json/collection/v2.1.0/"},
            "auth": {"type": "bearer", "bearer": [{"key": "token", "value": "{{tok}}"}]},
            "item": [{"name": "f", "item": [{"name": "get", "request": {
                "method": "GET", "url": {"raw": "{{host}}/users/:id?verbose={{v}}",
                                         "variable": [{"key": "id", "value": "42"}]}}}]}]}),
            encoding="utf-8")
        env = d / "env.json"
        env.write_text(json.dumps({"values": [{"key": "tok", "value": "abc"},
                                              {"key": "v", "value": "yes"},
                                              {"key": "off", "value": "x", "enabled": False}]}),
                       encoding="utf-8")
        (method, url, _, _, _, auth), = iter_postman(coll, env, "https://api.test/")
        self.assertEqual((method, url), ("GET", "https://api.test/users/42?verbose=yes"))
        self.assertEqual(auth, {"Authorization": "Bearer abc"})


class ScanFromRecordings(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        """One scan that knows only the recordings: nothing is crawled."""
        cls.app = App()
        cls.addClassCleanup(cls.app.close)
        wd = tempdir(cls)
        files = write_recordings(cls.app.base, wd)
        imports = [a for p in files.values() for a in ("--import", p)]
        cls.r = scan(cls.app, wd, "--max-pages", "0", "--no-api-discovery",
                     "--checks", "sqli-error,sqli-boolean,xss,xxe", *imports)

    def test_each_file_is_imported(self):
        """Every format is recognized and read."""
        self.assertEqual(self.r.code, 0, self.r.output[-2000:])
        for name, fmt in (("item.req", "raw"), ("session.har", "har"), ("burp.xml", "burp"),
                          ("shop.postman_collection.json", "postman")):
            self.assertIn(f"{name}: {fmt}, 1 request(s)", self.r.output)

    def test_each_recorded_request_is_tested(self):
        """Each recording leads to its own hole."""
        self.assertTrue(self.r.find("sqli", "/item", "id"), "raw request")
        self.assertTrue(self.r.find("xss", "/search", "q"), "HAR")
        self.assertTrue(self.r.find("xxe", "/api/xml", method="POST"), "Burp export")
        self.assertTrue(self.r.find("sqli", "/api/items", "name", "json", "POST"), "Postman")

    def test_no_page_is_crawled(self):
        sent = {r["url"].split("?")[0].replace(self.app.base, "")
                for r in self.r.requests() if not r.get("skipped")}
        seeds = {"/", "/robots.txt", "/sitemap.xml"}     # read even with --max-pages 0
        self.assertLessEqual(sent, seeds | {"/item", "/search", "/api/xml", "/api/items"})
        self.assertNotIn("/static/logo.png", sent)       # static files in a HAR are skipped


if __name__ == "__main__":
    unittest.main()
