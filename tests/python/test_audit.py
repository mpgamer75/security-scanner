"""Unit tests for lib/audit.py."""
import json
import os
import sys
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "lib"))
import audit  # noqa: E402


class TestAudit(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir = tmp.name
        self.log = os.path.join(self.dir, audit.LOG)
        self.data = os.path.join(self.dir, "data.txt")
        with open(self.data, "w", encoding="utf-8") as handle:
            handle.write("result\n")
        audit.append(self.dir, "run_start", {"target": "x"})
        audit.append(self.dir, "step_end", {"name": "é"})

    def edit_log(self, change):
        with open(self.log, encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        with open(self.log, "w", encoding="utf-8") as handle:
            handle.write("\n".join(change(lines)) + "\n")

    def test_intact(self):
        audit.finalize(self.dir)
        self.assertEqual(audit.verify(self.dir), [])

    def test_not_finalized(self):
        self.assertTrue(audit.verify(self.dir))

    def test_edited_removed_or_truncated_entries(self):
        def edited(lines):
            entry = json.loads(lines[0])
            entry["target"] = "y"
            return [json.dumps(entry)] + lines[1:]
        for change in (edited, lambda l: [l[0]] + l[2:], lambda l: l[:-1]):
            self.setUp()
            audit.finalize(self.dir)
            self.edit_log(change)
            self.assertTrue(audit.verify(self.dir))

    def test_changed_added_and_deleted_files(self):
        audit.finalize(self.dir)
        extra = os.path.join(self.dir, "extra.txt")
        with open(extra, "w", encoding="utf-8"):
            pass
        self.assertEqual(audit.verify(self.dir), ["unlisted file: extra.txt"])
        os.remove(extra)
        with open(self.data, "a", encoding="utf-8") as handle:
            handle.write("x")
        self.assertEqual(audit.verify(self.dir), ["modified file: data.txt"])
        os.remove(self.data)
        self.assertEqual(audit.verify(self.dir), ["missing file: data.txt"])

    def test_parallel_appends_keep_the_chain(self):
        with ThreadPoolExecutor(8) as pool:
            list(pool.map(lambda i: audit.append(self.dir, "step", {"i": str(i)}), range(40)))
        audit.finalize(self.dir)
        self.assertEqual(audit.verify(self.dir), [])


if __name__ == "__main__":
    unittest.main()
