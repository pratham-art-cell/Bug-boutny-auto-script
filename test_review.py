"""Static tool review and recorded approval checks use synthetic local data."""

# Each example describes a tool on paper. The tests inspect metadata and saved decisions
# without giving the tool permission to run.
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest.mock import patch

from bbscan.cli import main
from bbscan.review import review_inventory

EXAMPLE = Path(__file__).parent / "examples" / "review"


class ReviewTests(unittest.TestCase):
    def test_review_does_not_run_tools_or_open_connections(self):
        """Reading an inventory and a call log needs no network and no other program."""
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()), \
                patch("socket.socket.connect", side_effect=AssertionError("network disabled")), \
                patch("subprocess.Popen", side_effect=AssertionError("process disabled")):
            folder = Path(tmp) / "reports"
            status = main(["--mcp-file", str(EXAMPLE / "tools.json"),
                           "--agent-log", str(EXAMPLE / "calls.ndjson"),
                           "--report-dir", str(folder), "--fail-on", "high"])
            self.assertEqual(status, 1)
            data = json.loads((folder / "findings.json").read_text())
            self.assertEqual({f["type"] for f in data}, {"mcp-risky-tool", "agent-tool-misuse"})
            self.assertTrue(all(f["param"] == "delete_file" for f in data))
            meta = json.loads((folder / "scan.json").read_text())
            self.assertEqual(meta["tools_reviewed"], 2)
            self.assertEqual(meta["calls_reviewed"], 3)
            self.assertTrue((folder / "report.md").is_file())
            self.assertTrue((folder / "report.sarif").is_file())
            self.assertFalse((folder / "report.html").exists())
            self.assertEqual(main(["--mcp-file", str(EXAMPLE / "tools.json"),
                                   "--agent-log", str(EXAMPLE / "calls.ndjson"),
                                   "--compare", str(folder), "--fail-on", "high", "--fail-on-new"]), 0)

    def test_unknown_calls_and_missing_approvals_are_grouped_without_arguments(self):
        """200 equal calls become one finding, and the arguments of the calls are not copied."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "records.jsonl"
            path.write_text('{"tool":"unknown","approved":true,"args":"PRIVATE"}\n' * 200)
            out, stats = review_inventory([], path)
            self.assertEqual(stats["calls_reviewed"], 200)
            self.assertEqual(len(out), 1)
            self.assertIn("200 calls", out[0]["evidence"])
            self.assertNotIn("PRIVATE", json.dumps(out))

    def test_read_only_conflict_and_hidden_description(self):
        """A tool that says "read only" but deletes, with an invisible character in its
        description."""
        out, _ = review_inventory([{"name": "delete_file", "description": "test\u200bhello",
                                    "annotations": {"readOnlyHint": True}}])
        self.assertEqual({r["type"] for r in out}, {"mcp-risky-tool", "mcp-tool-poisoning"})
        self.assertIn("conflicts", out[0]["evidence"])
        self.assertEqual(out[0]["severity"], "high")

    def test_baseline_changes_are_distinct(self):
        """New, missing and changed tools are told apart."""
        out, _ = review_inventory([{"name": "city", "description": "updated"}, {"name": "forecast"}],
                                  baseline={"tools": [{"name": "city"}, {"name": "traffic"}]})
        changes = {r["detail"] for r in out if r["type"] == "mcp-rug-pull"}
        self.assertEqual(changes, {"removed", "added", "changed"})

    def test_invalid_or_partial_inventories_do_not_pass(self):
        """Half a list must not look like a clean one."""
        for data in ({"result": {"tools": [], "nextCursor": "next"}},
                     [{"name": "one"}, {"name": "one"}], [{"name": "missing", "inputSchema": 1}],
                     {"tools": None}, ["broken"]):
            with self.subTest(inventory=data), self.assertRaises(ValueError):
                review_inventory(data)
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "log"
            log.write_text('{"tool":"demo","approved":"false"}\n')
            with self.assertRaisesRegex(ValueError, "line 1"):
                review_inventory([], log)

    def test_input_file_cannot_be_overwritten(self):
        """The inventory has the name of an output file: refuse, and leave it as it is."""
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()):
            inventory = Path(tmp) / "findings.json"
            inventory.write_text('[{"name":"weather"}]')
            with self.assertRaises(SystemExit) as exc:
                main(["--mcp-file", str(inventory), "--report-dir", tmp])
            self.assertEqual(exc.exception.code, 2)
            self.assertEqual(inventory.read_text(), '[{"name":"weather"}]')

    def test_conflicting_approval_fields_are_rejected_with_a_line_number(self):
        """"approved" given twice in one line: say which line, do not choose one."""
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp) / "calls.ndjson"
            log.write_text('\n{"tool":"demo","approved":false,"approved":true}\n')
            with self.assertRaisesRegex(ValueError, "line 2"):
                review_inventory([], log)

    def test_text_and_boolean_fields_are_not_coerced(self):
        # In Python an ordinary nonempty string is truthy, even "false".
        for fields in ({"annotations": {"readOnlyHint": "false"}},
                       {"annotations": {"destructiveHint": 1}}, {"title": False},
                       {"description": []}, {"inputSchema": {"properties": {"x": {"description": 0}}}}):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                review_inventory([{"name": "sample", **fields}])

    def test_invalid_options_create_no_partial_output(self):
        """Wrong options are noticed before the report folder is made."""
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()):
            baseline = Path(tmp) / "baseline.json"
            baseline.write_text("null")
            out = Path(tmp) / "output"
            for extra in (["--formats", "unknown"], ["--formats", ","], ["--formats", "md,html"],
                          ["--mcp-baseline", str(baseline)]):
                with self.subTest(args=extra), self.assertRaises(SystemExit) as exc:
                    main(["--mcp-file", str(EXAMPLE / "tools.json"), "--report-dir", str(out), *extra])
                self.assertEqual(exc.exception.code, 2)
                self.assertFalse(out.exists())

    def test_review_will_not_overwrite_an_unrelated_report(self):
        """A folder with the findings of something else is left alone."""
        with tempfile.TemporaryDirectory() as tmp, redirect_stderr(io.StringIO()):
            old = Path(tmp) / "findings.json"
            old.write_text('[{"type":"existing"}]')
            with self.assertRaises(SystemExit):
                main(["--mcp-file", str(EXAMPLE / "tools.json"), "--report-dir", tmp])
            self.assertEqual(old.read_text(), '[{"type":"existing"}]')
