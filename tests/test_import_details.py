"""Importing recorded traffic and API descriptions that are not perfect: damaged entries,
unusual encodings, old formats, very large schemas, logins for other companies' APIs."""

# Real exports are written by many tools. One odd entry may cost that entry, never the file.
import json
import time
import unittest
from collections import Counter
from types import SimpleNamespace

from bbscan.http import HttpClient, Scope
from bbscan.importers import (Importer, check_files, detect_format, iter_burp, iter_har,
                              iter_openapi, iter_postman, load_spec_text, login_hints)
from tests.helpers import must
from tests.support import HAVE_YAML, tempdir

LOCAL = "http://localhost:8080/"
SCOPE = Scope(["localhost"])


def schema_doc(**paths):
    """An API description with schemas that point to themselves and grow very large."""
    leaf = {"type": "object", "properties": {f"s{i}": {"type": "string"} for i in range(40)}}
    middle = {"type": "object", "properties": {f"r{i}": leaf for i in range(40)}}
    thing = {"type": "object", "properties": {
        "id": {"type": "integer", "readOnly": True}, "name": {"type": "string"},
        "parent": {"$ref": "#/components/schemas/Thing"},
        "status": {"allOf": [{"$ref": "#/components/schemas/Status"}]},
        "ownerId": {"type": "string"}}}
    return {"openapi": "3.0.0", "servers": [{"url": "https://prod.example.com/v1"}],
            "security": [{"k": []}], "components": {
                "securitySchemes": {"k": {"type": "apiKey", "in": "header", "name": "X-API-Key"}},
                "schemas": {"Thing": thing, "Status": {"type": "string", "enum": ["active"]},
                            "Middle": middle, "Huge": {"type": "object", "properties": {
                                f"q{i}": {"$ref": "#/components/schemas/Middle"}
                                for i in range(40)}}}},
            "paths": paths}


def json_body(name):
    """An operation that takes this schema as its JSON body."""
    return {"requestBody": {"content": {"application/json": {
        "schema": {"$ref": f"#/components/schemas/{name}"}}}}}


class ApiDescriptions(unittest.TestCase):
    def requests(self, doc):
        """All requests of a description, for the local target."""
        return [req for req, _ in iter_openapi(doc, None, LOCAL, SCOPE)]

    def test_a_schema_that_contains_itself(self):
        body = must(self.requests(schema_doc(**{"/a": {"post": json_body("Thing")}}))[0].body)
        self.assertEqual(body["status"], "active")
        self.assertEqual(body["ownerId"], "1")
        self.assertNotIn("id", body)            # readOnly: the server refuses it in a request

    def test_a_huge_schema_is_cut_and_quick(self):
        """40 x 40 x 40 fields would make 64,000 injection points out of one request."""
        start = time.perf_counter()
        body = self.requests(schema_doc(**{"/a": {"post": json_body("Huge")}}))[0].body
        self.assertLess(len(json.dumps(body)), 20_000)
        self.assertLess(time.perf_counter() - start, 2)

    def test_a_path_without_operations_and_the_login_hint(self):
        """An empty path is skipped; the description says which header the API wants."""
        doc = schema_doc(**{"/none": None, "/ok/{id}": {"get": {}}})
        self.assertEqual([r.url for r in self.requests(doc)], [LOCAL + "v1/ok/1"])
        self.assertEqual(login_hints(doc), {"header X-API-Key"})

    def test_swagger_2_forms_with_a_minimum(self):
        """The older format. The example value respects the smallest allowed number."""
        doc = {"swagger": "2.0", "host": "localhost:8080", "basePath": "/v2", "schemes": ["https"],
               "paths": {"/p": {"post": {"consumes": ["application/x-www-form-urlencoded"],
                                         "parameters": [{"name": "n", "in": "formData",
                                                         "type": "integer", "minimum": 3}]}}}}
        req, = self.requests(doc)
        self.assertEqual((req.url, [list(p) for p in must(req.body)]), (LOCAL + "v2/p", [["n", "3"]]))

    @unittest.skipUnless(HAVE_YAML, "PyYAML is not installed")
    def test_dates_in_yaml_become_text(self):
        """YAML turns 2024-05-06 into a date object, which no request can carry."""
        doc = load_spec_text("openapi: 3.0.0\npaths:\n  /d:\n    get:\n      parameters: "
                             "[{name: day, in: query, example: 2024-05-06}]\n")
        self.assertEqual([list(p) for p in self.requests(doc)[0].query], [["day", "2024-05-06"]])


class RecordedTraffic(unittest.TestCase):
    def setUp(self):
        """A folder for the recordings."""
        self.folder = tempdir(self)

    def file(self, name, data, encoding="utf-8"):
        """Write a file; everything but text becomes JSON."""
        path = self.folder / name
        path.write_text(data if isinstance(data, str) else json.dumps(data), encoding=encoding)
        return str(path)

    def test_har_in_utf_16_with_a_damaged_entry_and_an_upload(self):
        """One bad entry is counted and skipped, the others are used."""
        upload = {"method": "POST", "url": LOCAL + "up", "postData": {
            "mimeType": "multipart/form-data; boundary=q", "params": [
                {"name": "a", "value": "1"}, {"name": "f", "fileName": "x.png"}]}}
        path = self.file("traffic.har", {"log": {"entries": [
            None, {"request": upload}, {"request": {"url": LOCAL + "y?a=1"}}]}}, "utf-16")
        stats = Counter()
        self.assertEqual(detect_format(path), "har")
        first, second = iter_har(path, stats)
        self.assertEqual((first[0], first[1], second[1]), ("POST", LOCAL + "up", LOCAL + "y?a=1"))
        self.assertIn('name="a"', str(first[3]))
        self.assertIn('filename="', str(first[3]))
        self.assertEqual(stats["unreadable"], 1)

    def test_damaged_burp_xml_is_an_error_with_a_reason(self):
        """A file that was cut off is named, without a traceback."""
        path = self.file("burp.xml", "<?xml version='1.0'?><items burpVersion='1'><item><url>x")
        with self.assertRaisesRegex(ValueError, "damaged XML"):
            list(iter_burp(path))

    def test_postman_2_0(self):
        """The older format: the login is an object, headers are text, the address is split."""
        path = self.file("collection.json", {
            "info": {"schema": "https://schema.getpostman.com/json/collection/v2.0.0/"},
            "auth": {"type": "basic", "basic": {"username": "u", "password": "{{pw}}"}},
            "variable": [{"key": "pw", "value": "s3"},
                         {"key": "baseUrl", "value": "http://localhost:8080/api"}],
            "item": [
                {"request": "{{baseUrl}}/plain"}, "junk", {"request": {"url": ["bad"]}},
                {"request": {"method": "POST", "header": "X-A: 1\nContent-Type: application/json",
                             "url": {"host": ["{{baseUrl}}"], "path": ["x", ":id"],
                                     "variable": [{"key": "id", "value": "7"}],
                                     "query": [{"key": "q", "value": "1"},
                                               {"key": "off", "value": "2", "disabled": True}]},
                             "body": {"mode": "raw", "raw": '{"a": "{{pw}}"}'}}},
                {"request": {"method": "GET", "url": "localhost:8080/open",
                             "auth": {"type": "noauth"}}}]})
        stats = Counter()
        plain, post, public = iter_postman(path, None, LOCAL, stats)
        login = {"Authorization": "Basic dTpzMw=="}             # u:s3
        self.assertEqual((plain[1], plain[5]), (LOCAL + "api/plain", login))
        self.assertEqual(post[:4], ("POST", LOCAL + "api/x/7?q=1",
                                    {"X-A": "1", "Content-Type": "application/json"},
                                    '{"a": "s3"}'))
        self.assertEqual((public[1], public[5]), (LOCAL + "open", {}))
        self.assertEqual(stats["unreadable"], 1)

    def test_a_login_for_another_company_is_not_used_for_the_target(self):
        """A collection can hold keys of several services."""
        client = HttpClient(scope=SCOPE)
        result = SimpleNamespace(points={}, spec_urls=[], stats={})
        importer = Importer(SimpleNamespace(client=client), SimpleNamespace(), result, print)
        importer.add_capture("GET", "https://api.pay.example/v1", {"Authorization": "Bearer PAY"},
                             None, "", src="har")
        self.assertEqual((importer.auth_seen, importer.stats["out_of_scope"]), ({}, 1))
        importer.add_capture("GET", LOCAL + "a?b=1", {"Authorization": "Bearer OWN"}, None, "",
                             src="har")
        self.assertEqual(importer.auth_seen, {"authorization": "Bearer OWN"})

    def test_a_wrong_file_is_noticed_before_the_scan(self):
        odd = self.file("notes.txt", "just some notes")
        for imports, message in ((["missing.har"], "no such file"), ([odd], "unrecognised format")):
            with self.assertRaisesRegex(ValueError, message):
                check_files(SimpleNamespace(imports=imports, openapi=[], postman_env=None))
        # an address is fetched later and is no file
        check_files(SimpleNamespace(imports=[], openapi=["https://x.test/openapi.json"],
                                    postman_env=None))


if __name__ == "__main__":
    unittest.main()
