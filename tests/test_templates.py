"""The template engine: community templates (Nuclei format) against a small local shop."""

# Templates come from the internet. Two things matter: a template has to mean the same as in
# Nuclei (no false alarm, nothing silently skipped), and a broken one must not end the scan.
import io
import json
import unittest
import zipfile
from types import SimpleNamespace
from unittest import mock

from bbscan import templates
from bbscan.checks.templates import TemplateCheck, run_template
from bbscan.http import HttpClient, Scope
from bbscan.templates import _base64_lines, _compare_versions, _murmur3, dsl_eval
from tests.support import HAVE_YAML, Server, tempdir

ICON = bytes(range(256)) * 20


class Shop:
    """A shop in the folder /shop/ with a login that needs a token and a cookie."""

    def __init__(self, testcase):
        self.log = []                   # (method, path)
        self.server = Server(testcase, self.answer)
        self.start = self.server.url + "/shop/index.php?x=1"

    def answer(self, method, path, headers, body):
        """The pages of the shop."""
        self.log.append((method, path))
        cookie = headers.get("Cookie") or ""
        if method == "POST":
            ok = "nonce=abc123" in body and "sid=xyz" in cookie and body.endswith("pw=x")
            return 200, {"Set-Cookie": "auth=yes; Path=/" if ok else None}, \
                "welcome" if ok else "bad"
        if path == "/shop/login":
            return 200, {"Set-Cookie": "sid=xyz; Path=/"}, '<input name="nonce" value="abc123">'
        if path == "/shop/admin":
            return (200, {}, "Admin area") if "auth=yes" in cookie else (403, {}, "no")
        if path == "/shop/favicon.ico":
            return 200, {"Content-Type": "image/x-icon"}, ICON
        if path == "/shop/api":
            return 200, {"Content-Type": "application/json"}, \
                json.dumps({"data": [{"version": "4.2.1"}]})
        return (404 if "nope" in path else 200), {"X-Powered-By": "ShopCMS 3.1"}, \
            f"<h1>Shop</h1> host={headers.get('Host')}"


class Matching(unittest.TestCase):
    """One template at a time."""

    def setUp(self):
        """A new shop for each test."""
        self.shop = Shop(self)
        self.client = HttpClient(scope=Scope(["127.0.0.1"]))

    def context(self, **opts):
        """The few parts of a scan that a template needs."""
        self.reports = []
        ctx = SimpleNamespace(
            client=self.client, oast=None, kb={}, printer=lambda *a: None,
            opts=SimpleNamespace(workers=1, **opts),
            request=lambda method, url, **k: self.client.request(method, url, **k),
            report=lambda *a, **k: self.reports.append((a, k)),
            map=lambda fn, items: [fn(i) for i in items])
        return ctx

    def match(self, *http, **more):
        """Run a template made of these http blocks. Returns the confidence or None."""
        ctx = self.context()
        tpl = {"id": "t", "info": {"name": "T", "severity": "low"}, "http": list(http), **more}
        matched = run_template(ctx, tpl, self.shop.start)
        self.assertEqual(bool(matched), bool(self.reports))
        return self.reports[0][0][1] if self.reports else None

    def test_a_login_in_several_steps(self):
        """The token of the first answer is used in the second request of the same block, and
        the cookies stay in the template."""
        block = {"raw": ["GET /login HTTP/1.1\nHost: {{Hostname}}\n",
                         "@timeout: 20s\nPOST /login HTTP/1.1\nHost: {{Hostname}}\nContent-Type: "
                         "application/x-www-form-urlencoded\n\nnonce={{nonce}}&pw=x",
                         "GET /admin HTTP/1.1\nHost: {{Hostname}}\n"],
                 "extractors": [{"type": "regex", "name": "nonce", "internal": True, "group": 1,
                                 "regex": ['name="nonce" value="([^"]+)"']}],
                 "matchers": [{"type": "dsl", "condition": "and",
                               "dsl": ["status_code_3 == 200", 'contains(body_2, "welcome")']}]}
        self.assertEqual(self.match(block), "high")

    def test_flow_runs_the_second_block_only_after_the_first(self):
        """When the first block does not match, the second one is not even sent."""
        first = {"path": ["{{BaseURL}}/"], "matchers": [
            {"type": "word", "words": ["<h1>Shop</h1>"], "internal": True}]}
        api = {"path": ["{{BaseURL}}/api"], "matchers": [{"type": "status", "status": [200]}],
               "extractors": [{"type": "json", "name": "v", "json": [".data[0].version"]}]}
        self.assertEqual(self.match(first, api, flow="http(1) && http(2)"), "medium")
        self.assertIn("4.2.1", str(self.reports))
        nothing = {"path": ["{{BaseURL}}/nope"], "matchers": [{"type": "status", "status": [200]}]}
        self.shop.log.clear()
        self.assertIsNone(self.match(nothing, api, flow="http(1) && http(2)"))
        self.assertEqual(len(self.shop.log), 1)

    def test_icon_hash(self):
        """Many templates recognize a product by the hash of its icon."""
        number = _murmur3(_base64_lines(ICON).encode())
        block = {"path": ["{{BaseURL}}/favicon.ico"], "matchers": [{"type": "dsl", "dsl": [
            f'status_code == 200 && ("{number}" == mmh3(base64_py(body)))']}]}
        self.assertEqual(self.match(block), "high")
        block["matchers"][0]["dsl"] = ['"1" == mmh3(base64_py(body))']
        self.assertIsNone(self.match(block))

    def test_a_version_number_alone_is_only_medium(self):
        """Distributions fix old versions without changing the number."""
        block = {"path": ["{{BaseURL}}/api"],
                 "extractors": [{"type": "regex", "name": "version", "internal": True, "group": 1,
                                 "regex": ['"version": "([\\d.]+)"']}],
                 "matchers": [{"type": "dsl", "dsl": [
                     'status_code == 200 && compare_versions(version, "< 4.3")']}]}
        self.assertEqual(self.match(block), "medium")
        block["path"] = ["{{BaseURL}}/"]                    # no version on this page
        self.assertIsNone(self.match(block))

    def test_a_missing_header_never_matches(self):
        """"The header does not contain x" means nothing when there is no header."""
        for matcher in ({"type": "word", "part": "x_nothing", "negative": True, "words": ["a"]},
                        {"type": "dsl", "dsl": ['contains(x_nothing, "a")']}):
            self.assertIsNone(self.match({"path": ["{{BaseURL}}/"], "matchers": [matcher]}))
        both = {"type": "dsl", "dsl": ['contains(x_nothing, "a")',
                                       'contains(x_powered_by, "ShopCMS")']}
        self.assertEqual(self.match({"path": ["{{BaseURL}}/"], "matchers": [both]}), "medium")

    def test_a_foreign_host_header_is_sent_as_it_is(self):
        """Such templates look for pages that believe any host name."""
        block = {"raw": ["GET / HTTP/1.1\nHost: {{randstr}}.example\n"],
                 "matchers": [{"type": "word", "words": ["host={{randstr}}.example"]}]}
        self.assertEqual(self.match(block), "medium")

    def test_text_with_a_comma_stays_one_text(self):
        """It is not a list of two words."""
        block = {"path": "{{BaseURL}}/?a=1,2", "matchers": [{"type": "word", "words": "a, b"}]}
        self.assertIsNone(self.match(block))
        self.assertEqual(self.shop.log, [("GET", "/shop/?a=1,2")])

    def test_the_base_address_is_the_folder_of_the_start_page(self):
        """/shop/index.php?x=1 means /shop, as in Nuclei."""
        self.match({"path": ["{{BaseURL}}/a", "{{RootURL}}/b"],
                    "matchers": [{"type": "status", "status": [999]}]})
        self.assertEqual([path for _, path in self.shop.log], ["/shop/a", "/b"])

    @unittest.skipUnless(HAVE_YAML, "PyYAML is not installed")
    def test_the_same_page_is_requested_once_and_broken_files_are_counted(self):
        folder = tempdir(self)
        for i in range(30):
            (folder / f"t{i}.yaml").write_text(
                f"id: t{i}\ninfo: {{name: T{i}, severity: low, tags: 'a,b'}}\nhttp:\n"
                f"  - path: ['{{{{BaseURL}}}}/']\n"
                f"    matchers: [{{type: word, words: ['nothing-{i}']}}]\n", encoding="utf-8")
        for name, text in (("a", "id: a\nhttp: {a: 1}\n"), ("b", "id: [\n"),
                           ("c", "id: c\nhttp:\n  - path: ['{{BaseURL}}/']\n    matchers: "
                                 "[{type: regex, regex: ['(unclosed']}]\n"),
                           ("d", "id: d\nhttp:\n  - path: ['{{BaseURL}}/']\n    matchers: "
                                 "[{type: dsl, dsl: ['generate_jwt(1)']}]\n"),
                           ("e", "x" * (templates.MAX_FILE + 1))):
            (folder / f"broken-{name}.yaml").write_text(text, encoding="utf-8")
        ctx = self.context(target=self.shop.start, templates=[str(folder)], templates_dir=None,
                           template_tags=[], template_exclude_tags=[], template_severity=[],
                           template_ids=[])
        TemplateCheck().run(ctx, self.shop.start)
        result = ctx.kb["templates"]
        self.assertEqual((result["ran"], result["matched"]), (30, 0))
        self.assertEqual(len(self.shop.log), 1)
        # one for each broken file: wrong structure, no YAML, bad pattern, unknown function, size
        problems = {k: v for k, v in result.items() if k not in ("ran", "matched", "selected")}
        self.assertEqual(sum(problems.values()), 5, problems)


class Expressions(unittest.TestCase):
    def test_murmur3_equals_the_published_values(self):
        """Our own hash function, compared with known results."""
        for text, number in (("", 0), ("hello", 613153351), ("hello, world", 345750399),
                             ("The quick brown fox jumps over the lazy dog", 776992547)):
            self.assertEqual(_murmur3(text.encode()), str(number), text)

    def test_versions(self):
        for version, rules, expected in (
                ("2.4", ["== 2.4.0"], True), ("2.4.49", [">= 2.4.49", "< 2.4.51"], True),
                ("10.0", ["< 9.9"], False), ("1.2.3", ["<= 1.2, > 1.0"], False)):
            self.assertEqual(_compare_versions(version, *rules), expected, (version, rules))
        with self.assertRaises(ValueError):             # "unknown" is not older than a fix
            _compare_versions("unknown", "< 2.0")

    def test_functions_added_for_the_community_set(self):
        """Functions that public templates use."""
        for expr, expected in (('trim_prefix("abc", "a")', "bc"), ('reverse("abc")', "cba"),
                               ('to_title("shop cms")', "Shop Cms"), ('crc32("abc")', 891568578),
                               ('equals_any("b", "a", "b")', True), ('hex_decode("6869")', "hi"),
                               ('line_starts_with("a\\nshop", "shop")', True)):
            self.assertEqual(str(dsl_eval(expr, {})), str(expected), expr)


class Updating(unittest.TestCase):
    """--update-templates, with a made-up download."""

    def setUp(self):
        """`dest` is the folder of the templates, `said` collects the messages."""
        self.parent = tempdir(self)
        self.dest = self.parent / "community"
        self.said = []

    @staticmethod
    def archive(*names):
        """A zip file like the one of the template project."""
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as z:
            for name in names:
                z.writestr("nuclei-templates-main/" + name, "id: x\n")
        return raw.getvalue()

    def update(self, content, status=200):
        """Run the update with this answer (or this exception)."""
        import requests
        answer = mock.MagicMock(status_code=status, headers={"ETag": '"v1"'})
        answer.__enter__.return_value = answer
        answer.iter_content.return_value = [content]
        effect = content if isinstance(content, Exception) else [answer]
        with mock.patch.object(requests.Session, "get", side_effect=effect):
            return templates.update_templates(str(self.dest), printer=self.said.append)

    def test_only_http_templates_inside_the_folder_are_unpacked(self):
        self.assertEqual(self.update(self.archive(
            "http/cves/a.yaml", "http/b.yaml", "dns/c.yaml", "http/fuzzing/d.yaml",
            "http/../../../evil.yaml", "README.md")), 0)
        self.assertEqual(sorted(p.name for p in self.dest.rglob("*.yaml")), ["a.yaml", "b.yaml"])
        self.assertFalse(list(self.parent.rglob("evil.yaml")))
        self.assertEqual([p.name for p in self.parent.iterdir()], ["community"])   # no leftovers

    def test_a_failed_update_keeps_the_old_templates(self):
        """A wrong file, no network, a locked folder - and then an update that works."""
        import requests
        self.assertEqual(self.update(self.archive("http/old.yaml")), 0)
        for content in (b"<html>captive portal</html>", requests.ConnectionError("no network")):
            self.assertEqual(self.update(content), 1)
            self.assertIn("update failed", self.said[-1])
        with mock.patch("bbscan.templates.os.replace", side_effect=self.locked()):
            self.assertEqual(self.update(self.archive("http/new.yaml")), 1)
        self.assertEqual([p.name for p in self.dest.rglob("*.yaml")], ["old.yaml"])
        self.assertEqual(self.update(self.archive("http/new.yaml")), 0)
        self.assertEqual([p.name for p in self.dest.rglob("*.yaml")], ["new.yaml"])

    def locked(self):
        """os.replace() that cannot move the new folder into place (a file is in use)."""
        real = templates.os.replace

        def replace(src, dst):
            """Fails like Windows does when a file in the folder is open."""
            if ".templates-new-" in str(src):
                raise PermissionError("the folder is in use")
            real(src, dst)
        return replace

    def test_a_folder_of_the_user_is_never_replaced(self):
        """Only a folder that an earlier update made may be replaced."""
        self.dest.mkdir()
        (self.dest / "mine.yaml").write_text("id: mine\n", encoding="utf-8")
        self.assertEqual(self.update(self.archive("http/new.yaml")), 2)
        self.assertTrue((self.dest / "mine.yaml").exists())


if __name__ == "__main__":
    unittest.main()
