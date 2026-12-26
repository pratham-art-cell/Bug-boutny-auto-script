"""Regression tests for saved findings, proof files and offline reports."""

# The fixtures use the word SECRET as a visible marker. If it appears in a protected
# output, a redaction test should fail.
import io
import json
import os
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

from bbscan import kb, report
from bbscan.cli import main
from bbscan.findings import EvidenceStore, FindingStore, load_evidence
from bbscan.http import Resp
from bbscan.util import JsonlWriter, atomic_text_stream, atomic_write_json, iter_jsonl
from tests.helpers import must


def exchange():
    """A request and its answer with the word SECRET in every place where secrets occur."""
    return Resp("POST", "https://example.invalid/?token=SECRET&tag=public", 200, "OK",
                {"content-type": "application/json", "SET-Cookie": "private=SECRET",
                 "Location": "/next?key=SECRET"},
                b'{"list":[{"access_token":"SECRET","id":9}]}', 47, 0.1,
                req_headers={"content-TYPE": "application/x-www-form-urlencoded",
                             "X-API-Key": "SECRET-1234567890", "Cookie": "id=SECRET"},
                req_body=b"%70assword=SECRET&a=1&password=SECRET&b=two")


class ReportTests(unittest.TestCase):
    def setUp(self):
        """The usual file names in a temporary folder."""
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder = Path(tmp.name)
        self.ev = self.folder / "evidence.jsonl"
        self.journal = self.folder / "findings.jsonl"
        self.saved = self.folder / "findings.json"

    def test_header_url_form_json_redaction_and_opt_out(self):
        """Secrets are masked in headers, addresses, forms and JSON - and stay with
        --log-secrets."""
        for enabled in (True, False):
            store = EvidenceStore(self.ev, redact=enabled)
            try:
                offset = store.save("sample", exchange())
            finally:
                store.close()
            record = must(load_evidence(self.ev, offset, "sample"))
            self.assertEqual("SECRET" in json.dumps(record), not enabled)
            self.assertIn("tag=public", record["request"]["url"])
            self.assertIn("a=1", record["request"]["body"])
            self.assertEqual(json.loads(record["response"]["body"])["list"][0]["id"], 9)
            self.assertIsNone(load_evidence(self.ev, offset, "wrong"))
        self.assertIsNone(load_evidence(self.ev, -1))

    def test_truncated_structured_body_is_not_exposed(self):
        """A body that was cut cannot be read as JSON or as a form, so it could show a secret."""
        store = EvidenceStore(self.ev, max_body=22)
        try:
            record = store.exchange(exchange())
            self.assertNotIn("SECRET", json.dumps(record))
            self.assertTrue(record["response"]["body_truncated"])
            self.assertTrue(record["request"]["body_truncated"])
        finally:
            store.close()

    def test_public_export_keeps_ids_and_leaves_source_untouched(self):
        """The files get masked copies; the finding in memory keeps the original."""
        findings = FindingStore(self.journal, EvidenceStore(self.ev), quiet=True)
        try:
            resp = exchange()
            proof = {"steps": [{"access_token": "SECRET", "url": resp.url}]}
            item = must(findings.add(ftype="sample", confidence="medium", evidence=resp.url,
                                     url=resp.url, proof=proof, resp=resp))
            public = findings.values(for_report=True)[0]
            self.assertEqual(public["id"], item["id"])
            self.assertEqual(findings.values()[0]["url"], resp.url)
            self.assertEqual(proof["steps"][0]["access_token"], "SECRET")
            self.assertNotIn("SECRET", json.dumps(public))
            self.assertNotIn("SECRET", self.journal.read_text())
            self.assertNotIn("SECRET", self.ev.read_text())
        finally:
            findings.close()

    def test_related_exchanges_are_consumed_lazily(self):
        """Only as many exchanges are read as are stored."""
        def source():
            """One that failed, four good ones, then a trap."""
            yield None
            for _ in range(4):
                yield exchange()
            raise AssertionError("read past the evidence limit")
        store = EvidenceStore(self.ev)
        try:
            offset = store.save("test", exchanges=source())
        finally:
            store.close()
        self.assertEqual(len(must(load_evidence(self.ev, offset))["related"]), 4)

    def test_recovery_retains_latest_update_and_labels_partial_coverage(self):
        """The scan was killed in the middle of a line: --report-only builds the reports from the
        journal, says that they are incomplete and changes nothing in it."""
        findings = FindingStore(self.journal, EvidenceStore(self.ev), quiet=True)
        try:
            f = must(findings.add(ftype="fixture", confidence="low", severity="medium",
                                  resp=exchange(), evidence="initial", fix="Review the setting"))
            findings.confirm(f["id"], "reviewed")
        finally:
            findings.close()
        with self.journal.open("ab") as stream:
            stream.write(b'{"type":"broken\xe2\x82')
        original = self.journal.read_bytes()
        atomic_write_json(self.folder / "state.json", {"target": "fixture:one", "started": "earlier",
                                                      "options": {"private": "SECRET"}})
        with patch("socket.socket.connect", side_effect=AssertionError("network disabled")), \
                redirect_stdout(io.StringIO()) as output:
            self.assertEqual(main(["--report-only", str(self.folder)]), 0)
        self.assertIn("line 3", output.getvalue())
        self.assertEqual(self.journal.read_bytes(), original)
        self.assertFalse(self.saved.exists())
        meta = json.loads((self.folder / "scan.json").read_text())
        self.assertEqual(meta["counts"]["medium"], 1)
        self.assertIn("Skipped 1", meta["stopped_early"])
        self.assertNotIn("SECRET", json.dumps(meta))
        self.assertFalse((self.folder / "report.html").exists())
        md = (self.folder / "report.md").read_text(encoding="utf-8")
        self.assertIn("Partial scan", md)
        self.assertIn("reviewed", md)
        self.assertIn("Review the setting", md)
        self.assertIn("tag=public", md)
        self.assertIn(f["id"], md)
        self.assertNotIn("SECRET", md)
        self.assertNotIn("<details>", md)
        sarif = json.loads((self.folder / "report.sarif").read_text())
        results = sarif["runs"][0]["results"]
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0]["properties"]["confidence"], "high")

    def test_torn_last_line_cannot_swallow_an_append(self):
        """A new record starts on a new line, whatever the last one looks like."""
        for tail in (b'{"a":', b'{"a":"\xf0\x9f', b'{"a":2}'):
            self.journal.write_bytes(b'{"a":1}\n' + tail)
            writer = JsonlWriter(self.journal)
            try:
                writer.write({"a": 3})
            finally:
                writer.close()
            values = [r["a"] for r in iter_jsonl(self.journal)]
            self.assertEqual(values, [1, 2, 3] if tail.endswith(b"}") else [1, 3])

    def test_empty_newer_journal_cannot_hide_a_completed_snapshot(self):
        atomic_write_json(self.saved, [{"type": "fixture", "id": "original"}])
        self.journal.touch()
        # Set a deterministic ordering even on file systems with coarse timestamps.
        os.utime(self.saved, (1000000000, 1000000000))
        for blank in (b"", b" \r\n\t", b"\xef\xbb\xbf", b"\xef\xbb\xbf\r\n" + b" " * 8200):
            with self.subTest(blank_length=len(blank)):
                self.journal.write_bytes(blank)
                self.assertEqual(report.load_findings(self.folder)[0]["id"], "original")
        self.journal.write_bytes(b"\xef\xbb\xbf\n" + b" " * 8200 + b'{"type":"fixture","id":"later"}')
        self.assertEqual(report.load_findings(self.folder)[0]["id"], "later")
        self.journal.write_text('{"type":"fixture","id":"updated"}\n')
        self.assertEqual(report.load_findings(self.folder)[0]["id"], "updated")

    def test_failed_atomic_write_preserves_original(self):
        """An interrupted write leaves the old file and no temporary one."""
        self.saved.write_text("original")
        with self.assertRaisesRegex(ValueError, "interrupted"):
            with atomic_text_stream(self.saved) as stream:
                stream.write("unfinished")
                raise ValueError("interrupted")
        self.assertEqual(self.saved.read_text(), "original")
        self.assertEqual(list(self.folder.glob(".tmp-*")), [])

    def test_report_escapes_untrusted_content_and_mismatched_evidence(self):
        """Text of the tested site cannot become a picture, a link or code in the report. Evidence
        that belongs to another finding is not shown."""
        store = EvidenceStore(self.ev)
        try:
            offset = store.save("unrelated", exchange())
        finally:
            store.close()
        raw = "<img src=x> [link](file:///sensitive) " + chr(96) * 3
        atomic_write_json(self.saved, [{"id": "sample", "type": "test", "title": raw,
                                       "url": "fixture:one", "severity": "medium",
                                       "evidence": raw, "evidence_offset": offset,
                                       "references": ["javascript:dummy"]}])
        report.regenerate(self.folder, ["md"], printer=lambda _: None)
        text = (self.folder / "report.md").read_text(encoding="utf-8")
        self.assertNotIn("<img src=x>", text)
        self.assertNotIn("tag=public", text)
        self.assertIn("Evidence record missing", text)
        self.assertNotIn('href="javascript:', text)
        self.assertNotIn("[link](", text)
        self.assertTrue(report._md_http("\n~~~\n").startswith("~~~~http"))

    def test_format_selection_and_legacy_name_rejection(self):
        """Only md and sarif exist. An unknown format writes nothing at all."""
        atomic_write_json(self.saved, [])
        with self.assertRaisesRegex(ValueError, "md and sarif"):
            report.regenerate(self.folder, ["md", "html"])
        self.assertEqual(list(self.folder.iterdir()), [self.saved])
        written = report.regenerate(self.folder, [" Markdown ", "md"], printer=lambda _: None)
        self.assertEqual(written, ["report.md"])
        self.assertFalse((self.folder / "report.sarif").exists())
        self.assertFalse((self.folder / "report.html").exists())

    def test_sarif_only_matches_both_formats_without_loading_exchanges(self):
        """SARIF needs no evidence file and contains no payload."""
        atomic_write_json(self.saved, [{"type": "fixture", "payload": "private",
                                       "id": "example", "evidence_offset": 0}])
        path = self.folder / "report.sarif"
        with patch("bbscan.report.evidence_reader", side_effect=AssertionError("unexpected read")):
            report.regenerate(self.folder, ["sarif"], printer=lambda _: None)
        first = path.read_bytes()
        self.assertNotIn(b"private", first)
        self.assertFalse((self.folder / "report.md").exists())
        report.regenerate(self.folder, None, printer=lambda _: None)
        self.assertEqual(first, path.read_bytes())

    def test_preview_distinguishes_missing_and_omitted_body_text(self):
        """"cut here" and "was never recorded" are different things."""
        side = {"body": "abcdefgh", "body_truncated_at_capture": True}
        for text in report._fmt_exchange({"request": side, "response": side}, 5):
            self.assertIn("abcde", text)
            self.assertNotIn("fgh", text)
            self.assertIn("3 more characters in evidence.jsonl", text)
            self.assertIn("truncated at capture", text)
        self.assertEqual(report._md(0), "0")

    def test_saved_updates_count_once_and_preserve_the_source(self):
        """Two versions of one finding count once; the newer one wins."""
        first = {"type": "fixture", "id": "one", "severity": "low", "proof": {"raw": "private"}}
        latest = dict(first, severity="high", evidence="last")
        atomic_write_json(self.saved, [first, latest])
        original = self.saved.read_bytes()
        report.regenerate(self.folder, None, printer=lambda _: None)
        counts = json.loads((self.folder / "scan.json").read_bytes())["counts"]
        self.assertEqual((counts["high"], counts["low"]), (1, 0))
        self.assertEqual(report.load_findings(self.saved), [latest])
        self.assertNotIn("proof", report.load_for_diff(self.saved)[0])
        self.assertEqual(self.saved.read_bytes(), original)
        md = (self.folder / "report.md").read_text(encoding="utf-8")
        self.assertIn("last", md)
        self.assertNotIn("private", md)

    def test_comparison_uses_legacy_identity_before_discarding_fields(self):
        """Findings of old versions have no ID; it is made from all of their fields."""
        first = {"type": "fixture", "detail": "one", "evidence": "same"}
        second = dict(first, detail="two")
        atomic_write_json(self.saved, [first, second])
        diff = report.diff_findings([first, second], report.load_for_diff(self.saved))
        self.assertEqual(diff["summary"]["unchanged"], 2)

    def test_legacy_site_findings_with_a_shared_prefix_remain_distinct(self):
        """Two findings whose texts begin alike get two IDs."""
        prefix = "Shared introduction " * 5
        rows = [{"type": "fixture", "evidence": prefix + tail} for tail in ("one", "two")]
        atomic_write_json(self.saved, rows)
        report.regenerate(self.folder, None, printer=lambda _: None)
        md = (self.folder / "report.md").read_text(encoding="utf-8")
        self.assertTrue(all(row["evidence"] in md for row in rows))
        ids = {row["id"] for row in report.load_for_diff(self.saved)}
        self.assertEqual(len(ids), 2)
        diff = report.diff_findings([], rows)
        self.assertEqual({row["id"] for row in diff["new"]}, ids)
        self.assertTrue(all("id" not in row for row in rows))

    def test_legacy_fields_with_embedded_separators_keep_their_boundaries(self):
        """"a|b" + "c" and "a" + "b|c" are two different findings."""
        rows = [{"type": "fixture", "url": "a\0b", "param": "c"},
                {"type": "fixture", "url": "a", "param": "b\0c"}]
        self.assertEqual(report.diff_findings([], rows)["summary"]["new"], 2)

    def test_duplicate_json_fields_do_not_change_a_previous_finding(self):
        """A record that gives its severity twice is refused; in a journal only this line is
        skipped."""
        ambiguous = '{"id":"A","type":"fixture","severity":"high","severity":"info"}'
        self.saved.write_text("[" + ambiguous + "]")
        with self.assertRaisesRegex(ValueError, "Duplicate field"):
            report.regenerate(self.folder, None)
        self.assertFalse((self.folder / "scan.json").exists())
        self.journal.write_text('{"id":"A","type":"fixture","severity":"high"}\n' + ambiguous)
        damaged = []
        rows = report.load_findings(self.journal, on_error=damaged.append)
        self.assertEqual(damaged, [2])
        self.assertEqual(rows[0]["severity"], "high")

    def test_stale_comparison_does_not_describe_replaced_findings(self):
        """After the findings changed, the old comparison is no longer mentioned in the report."""
        baseline = self.folder / "baseline.json"
        atomic_write_json(baseline, [])
        original = {"type": "fixture", "id": "first", "confidence": "high"}
        for rows in ([], [dict(original, id="other")], [dict(original, confidence="low")]):
            with self.subTest(rows=rows):
                atomic_write_json(self.saved, [original])
                report.regenerate(self.folder, None, compare=baseline, printer=lambda _: None)
                previous = (self.folder / "comparison.json").read_bytes()
                atomic_write_json(self.saved, rows)
                messages = []
                report.regenerate(self.folder, None, printer=messages.append)
                self.assertTrue(any("stale comparison" in msg for msg in messages))
                meta = json.loads((self.folder / "scan.json").read_bytes())
                self.assertNotIn("comparison", meta)
                self.assertNotIn("comparison_key", meta)
                self.assertNotIn("**New**", (self.folder / "report.md").read_text(encoding="utf-8"))
                self.assertEqual((self.folder / "comparison.json").read_bytes(), previous)

    def test_file_comparison_and_export_preserve_order_across_batches(self):
        """Large comparisons are written in batches; order and numbers stay right."""
        old = self.folder / "baseline.json"
        rows = [{"id": str(i), "type": "fixture", "severity": "low"} for i in range(800)]
        current = [dict(row, severity="high") for row in rows[300:]]
        current.extend({"id": f"new-{i}", "type": "fixture"} for i in range(300))
        atomic_write_json(old, rows)
        atomic_write_json(self.saved, current)
        diff = report.diff_files(old, self.folder)
        self.assertEqual(diff["summary"]["changed"], 500)
        report.regenerate(self.folder, ["sarif"], compare=old, printer=lambda _: None)
        saved = json.loads((self.folder / "comparison.json").read_bytes())
        self.assertEqual(saved["summary"], diff["summary"])
        self.assertEqual(saved["new"], [f"new-{i}" for i in range(300)])
        self.assertEqual(saved["fixed"], [str(i) for i in range(300)])
        self.assertEqual([c["id"] for c in saved["changed"]], [str(i) for i in range(300, 800)])

    def test_legacy_ratings_match_the_same_file_after_rebuild(self):
        """A file compared with itself has no changes."""
        atomic_write_json(self.saved, [{"type": "fixture", "url": "fixture:one"}])
        report.regenerate(self.folder, ["md"], compare=str(self.saved), printer=lambda _: None)
        comparison = json.loads((self.folder / "comparison.json").read_bytes())
        self.assertEqual(comparison["summary"]["unchanged"], 1)
        self.assertEqual(comparison["changed"], [])

    def test_scores_survive_rebuild_and_comparison_without_explicit_severity(self):
        """A finding with only a score gets the severity that belongs to it."""
        old = self.folder / "older.json"
        first = {"id": "one", "type": "fixture", "cvss": 1.0}
        second = dict(first, id="two", severity="high")
        atomic_write_json(old, [first, second])
        atomic_write_json(self.saved, [dict(first, cvss=9.8), dict(second, cvss=0.0)])
        report.regenerate(self.folder, None, compare=str(old), printer=lambda _: None)
        counts = json.loads((self.folder / "scan.json").read_bytes())["counts"]
        self.assertEqual((counts["critical"], counts["high"], counts["info"]), (1, 1, 0))
        diff = json.loads((self.folder / "comparison.json").read_bytes())
        self.assertEqual(diff["summary"]["unchanged"], 1)
        self.assertEqual(len(diff["changed"]), 1)
        change = diff["changed"][0]
        self.assertEqual((change["id"], change["old"], change["new"]), ("one", "low", "critical"))
        self.assertEqual(report.load_for_diff(self.saved)[0]["severity"], "critical")

    def test_saved_numeric_score_does_not_inherit_an_unrelated_vector(self):
        """A score that was given is not explained with the usual vector of the type."""
        kind = next(name for name, entry in kb.TYPES.items() if entry.get("vector"))
        atomic_write_json(self.saved, [{"id": "example", "type": kind, "cvss": 0.0}])
        report.regenerate(self.folder, None, printer=lambda _: None)
        md = (self.folder / "report.md").read_text(encoding="utf-8")
        self.assertIn("(INFO)", md)
        self.assertIn("**CVSS 3.1** 0.0", md)
        self.assertNotIn("CVSS:3.1/", md)

    def test_vector_only_update_is_scored_and_a_bad_update_is_skipped(self):
        """A CVSS vector is enough to calculate the score. A broken one is skipped with a
        message."""
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        row = {"type": "fixture", "id": "same", "cvss_vector": vector}
        self.journal.write_text(json.dumps(row) + "\n" + json.dumps(dict(row, cvss_vector="bad")))
        messages = []
        report.regenerate(self.folder, None, printer=messages.append)
        self.assertTrue(any("line 2" in message for message in messages))
        md = (self.folder / "report.md").read_text(encoding="utf-8")
        self.assertIn("(CRITICAL)", md)
        self.assertIn("**CVSS 3.1** 9.8", md)
        sarif = json.loads((self.folder / "report.sarif").read_bytes())["runs"][0]
        self.assertEqual(sarif["results"][0]["properties"]["severity"], "critical")
        self.assertEqual(sarif["tool"]["driver"]["rules"][0]["properties"]["security-severity"], "9.8")

    def test_escaped_surrogate_is_readable_in_utf8_markdown(self):
        """Half a character, as broken pages contain it, is shown as its code."""
        atomic_write_json(self.saved, [{"type": "fixture", "evidence": "part\udc80end"}])
        report.regenerate(self.folder, None, printer=lambda _: None)
        md = (self.folder / "report.md").read_text(encoding="utf-8")
        self.assertIn(r"part\udc80end", md)

    def test_comparison_cannot_overwrite_its_input(self):
        """The older file has the name of an output file: refuse, and leave it as it is."""
        atomic_write_json(self.saved, [])
        for name in ("comparison.json", "report.md", "report.sarif"):
            baseline = self.folder / name
            baseline.write_text('[{"id":"one","type":"fixture"}]')
            original = baseline.read_bytes()
            with self.subTest(file=name), self.assertRaisesRegex(ValueError, "distinct"):
                report.regenerate(self.folder, None, compare=baseline)
            self.assertEqual(baseline.read_bytes(), original)
            self.assertFalse((self.folder / "scan.json").exists())

    def test_legacy_saved_file_and_sarif(self):
        """Findings without an ID still work; one rule describes all findings of its type."""
        atomic_write_json(self.saved, [{"type": "fixture", "severity": "high", "url": "fixture:one"},
                                       {"type": "fixture", "severity": "low", "url": "fixture:two"}])
        report.regenerate(self.folder, None, printer=lambda _: None)
        run = json.loads((self.folder / "report.sarif").read_text())["runs"][0]
        self.assertEqual([r["level"] for r in run["results"]], ["error", "note"])
        self.assertEqual(len(run["tool"]["driver"]["rules"]), 1)
        self.assertEqual(len({r["partialFingerprints"]["findingId/v1"] for r in run["results"]}), 2)

    def test_compare_only_earlier_sibling_and_confidence_change(self):
        """--compare last takes the scan before this one of the same host. A new confidence is a
        change, not a new finding."""
        host = "my-app-01"
        for name in (host, host + "-test"):
            for date in ("01", "02", "03"):
                directory = self.folder / f"{name}-202602{date}-010203"
                atomic_write_json(directory / "findings.json", [])
        previous = report.find_previous(self.folder / f"{host}-20260202-010203")
        self.assertEqual(Path(must(previous)).name, f"{host}-20260201-010203")
        old = {"type": "example", "url": "fixture:one", "confidence": "low", "severity": "low"}
        new = dict(old, confidence="medium")
        diff = report.diff_findings([old], [new])
        self.assertEqual(diff["summary"]["changed"], 1)
        self.assertEqual(diff["summary"]["new"], 0)
        self.assertIn("id", diff["changed"][0]["new"])

    def test_kb_enrichment_keeps_confidence_separate(self):
        """How bad and how sure are two different things."""
        f = kb.enrich({"type": "fixture", "confidence": "low"},
                      vector="AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", fix="Review")
        self.assertEqual(f["cvss"], 9.8)
        self.assertEqual(f["severity"], "critical")
        self.assertEqual(f["confidence"], "low")
        self.assertEqual(f["remediation"], "Review")

    def test_invalid_journal_records_do_not_hide_later_updates(self):
        # The middle rows are legal JSON, but neither is a valid finding.
        self.journal.write_text('{"id":"first","type":"sample"}\n\n'
                                '{"type":true}\n{"type":"second","references":42}\n'
                                '{"id":"last","type":"other"}\n')
        errors = []
        rows = report.load_findings(self.journal, on_error=errors.append)
        self.assertEqual(errors, [3, 4])
        self.assertEqual([row["id"] for row in rows], ["first", "last"])
        with self.assertRaisesRegex(ValueError, "line 3"):
            report.load_findings(self.journal)

    def test_invalid_saved_fields_are_rejected_before_writing(self):
        """A wrong value in findings.json stops the rebuild before any file is written."""
        for field, value in (("cvss", True), ("cvss", 12), ("cvss", "unknown"),
                             ("cwe", 123), ("references", [True]), ("id", "")):
            with self.subTest(field=field, value=value):
                atomic_write_json(self.saved, [{"type": "test", field: value}])
                with self.assertRaises(ValueError):
                    report.regenerate(self.folder, None)
                self.assertFalse((self.folder / "scan.json").exists())

    def test_invalid_summary_does_not_replace_previous_report(self):
        """The same for scan.json: the old report stays."""
        atomic_write_json(self.saved, [])
        md = self.folder / "report.md"
        md.write_text("previous report")
        counts = {"new": "<b>unexpected text</b>", "fixed": 0, "changed": 0, "unchanged": 0}
        for bad in ([], {"comparison": counts}, {"metrics": {"run": []}},
                    {"metrics": {"run": {"peak_rss_mib": "large"}}}, {"profiles": ["a"]},
                    {"tools_reviewed": 2, "approval_log_supplied": True},
                    {"tools_reviewed": False}, {"calls_reviewed": -1},
                    {"tools_reviewed": 1, "approval_log_supplied": "false"}):
            with self.subTest(bad=bad):
                atomic_write_json(self.folder / "scan.json", bad)
                with self.assertRaises(ValueError):
                    report.regenerate(self.folder, None)
                self.assertEqual(md.read_text(), "previous report")

    def test_malformed_evidence_is_unavailable(self):
        """A damaged evidence record counts as missing."""
        for record in ({"request": 1}, {"response": {"headers": "bad"}},
                       {"request": {"body": []}}, {"related": ["bad"]}):
            atomic_write_json(self.ev, dict(record, finding="example"), indent=None)
            self.assertIsNone(load_evidence(self.ev, 0, "example"))

    def test_proof_only_update_preserves_original_exchange(self):
        store = FindingStore(self.journal, EvidenceStore(self.ev), quiet=True)
        self.addCleanup(store.close)
        first = must(store.add(ftype="sample", detail="same", evidence="initial",
                               confidence="low", resp=exchange()))
        last = must(store.add(ftype="sample", detail="same", evidence="reviewed",
                              confidence="high", proof={"source": "reviewer"}))
        # Byte zero is a real offset. A truthiness check would lose it.
        self.assertEqual(first["evidence_offset"], 0)
        self.assertEqual(last["evidence_offset"], 0)
        self.assertIn("request", must(load_evidence(self.ev, 0, last["id"])))
        self.assertEqual(report.load_findings(self.journal)[0]["proof"]["source"], "reviewer")

    def test_versioned_scores_and_bad_metrics(self):
        """CVSS 3.1 vectors are checked, and every type of finding has a severity."""
        vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
        self.assertEqual(kb.enrich({"type": "fixture"}, vector=vector)["cvss_vector"], vector)
        for bad in (vector + "/C:L", vector.replace("S:U", "S:X"),
                    vector.replace("AV:N", "AV:Z"), vector.replace("3.1", "4.0")):
            with self.subTest(vector=bad), self.assertRaises(ValueError):
                kb.cvss31(bad)
        for name in kb.TYPES:
            with self.subTest(name=name):
                self.assertIn(kb.enrich({"type": name})["severity"], kb.SEV_RANK)

    def test_report_only_compares_without_following_an_embedded_path(self):
        """--compare works without a scan. A later rebuild keeps the result and does not open the
        older file again."""
        old = self.folder / "old.json"
        atomic_write_json(old, [{"id": "A", "type": "first", "severity": "high"}])
        atomic_write_json(self.saved, [{"id": "B", "type": "second", "severity": "low"}])
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["--report-only", str(self.folder), "--compare", str(old)]), 0)
        path = self.folder / "comparison.json"
        data = json.loads(path.read_text())
        self.assertEqual(data["new"], ["B"])
        self.assertEqual(data["fixed"], ["A"])
        with patch("bbscan.report.compare_with", side_effect=AssertionError("implicit read")):
            report.regenerate(self.folder, ["md"], printer=lambda _: None)
        self.assertEqual(json.loads(path.read_text()), data)
        md = (self.folder / "report.md").read_text(encoding="utf-8")
        self.assertIn("1 no longer observed", md)
        self.assertIn("**New**", md)

    def written(self, meta, findings=()):
        """report.md for a scan with this scan.json."""
        atomic_write_json(self.saved, list(findings))
        atomic_write_json(self.folder / "scan.json", meta)
        report.regenerate(self.folder, ["md", "sarif"], printer=lambda _: None)
        return (self.folder / "report.md").read_text(encoding="utf-8")

    def test_the_report_says_what_was_covered(self):
        """"No findings" means little when the login failed or a check crashed."""
        text = self.written({
            "target": "https://a.test/", "profiles": {"user1": "NOT logged in: wrong password"},
            "metrics": {"run": {"html_pages": 4, "points_discovered": 9, "points_completed": 6,
                                "points_failed": 1, "points_not_tested": 2,
                                "request_attempts": 120, "refused_requests": 3,
                                "check_errors": {"xss": 2}}},
            "templates": {"ran": 5, "matched": 0},
            "uploaded_files": [{"form": "https://a.test/up", "file": "bbscan-1.html"}]})
        for part in ("NOT logged in: wrong password", "4 pages, 9 injection points",
                     "6 of 9 injection points (1 failed, 2 not reached)",
                     "120 sent, 3 not sent because of the safety rules", "xss (2x)",
                     "5 run, 0 matched", "bbscan-1.html", "Nothing was reported. This is not a "
                     "proof that the application is secure"):
            with self.subTest(part=part):
                self.assertIn(part, text.replace("\\", ""))

    def test_the_coverage_of_the_ai_modes(self):
        """MCP audit, agent probes and honeypot have their own lines."""
        text = self.written({
            "target": "mcp", "tool_calls_total": 0,
            "mcp": {"server": {"name": "shop"}, "tools": 7, "risky_tools": 2, "prompts": 1},
            "agent_cases": [{"result": "vulnerable"}, {"result": "resisted"},
                            {"result": "resisted"}, {"result": "error"}]}).replace("\\", "")
        for part in ("shop: 7 tools (2 to review), 1 prompts, 0 resources",
                     "4 sent, 1 worked, 2 resisted, 1 without a usable reply",
                     "0 tool calls received - the agent did not use the server"):
            with self.subTest(part=part):
                self.assertIn(part, text)

    def test_odd_coverage_numbers_do_not_stop_the_report(self):
        """scan.json is an ordinary file; somebody may have edited it."""
        text = self.written({"target": "https://a.test/", "mcp": [], "agent_cases": {"a": 1},
                             "tool_calls_total": -4, "uploaded_files": "x", "templates": 3})
        self.assertNotIn("Honeypot", text)
        self.assertNotIn("Agent probes", text)

    def test_sarif_places_are_valid_addresses(self):
        """GitHub refuses results without a line, and addresses with raw characters."""
        self.written({"target": "https://a.test/"}, [
            {"id": "a", "type": "xss", "url": 'https://a.test/s?q=a b"<c>&p=%41', "param": "q"},
            {"id": "b", "type": "sqli", "url": ""}])
        results = json.loads((self.folder / "report.sarif").read_text("utf-8"))["runs"][0][
            "results"]
        places = {r["partialFingerprints"]["findingId/v1"]:
                  r["locations"][0]["physicalLocation"] for r in results}
        self.assertEqual(places["a"]["artifactLocation"]["uri"],
                         "https://a.test/s?q=a%20b%22%3Cc%3E&p=%41")
        self.assertEqual(places["b"]["artifactLocation"]["uri"], "unknown")
        self.assertTrue(all(p["region"] == {"startLine": 1} for p in places.values()))
