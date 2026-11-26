"""Tests for process_tree.py - run with:  python -m unittest  (or pytest)"""
import contextlib
import csv
import io
import os
import re
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import process_tree  # noqa: E402

SAMPLE = os.path.join(ROOT, "examples", "sample_events.xml")


def read_csv(path):
    with open(path, encoding="utf-8-sig", newline="") as fh:
        r = csv.DictReader(fh)
        return r.fieldnames, list(r)


class Run:
    """Run the CLI in a temp folder and load both output files."""

    def __init__(self, *args):
        self.tmp = tempfile.TemporaryDirectory()
        out = os.path.join(self.tmp.name, "tree.csv")
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            process_tree.main(list(args) + ["-o", out])
        self.stdout = buf.getvalue()
        self.cols, self.rows = read_csv(out)
        _, self.nodes = read_csv(os.path.join(self.tmp.name, "tree_nodes.csv"))
        self.tmp.cleanup()

    @property
    def paths(self):
        return [n["TreePath"] for n in self.nodes]


class SampleTree(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = Run(SAMPLE, "--match", "evil.exe")

    def test_tree(self):
        self.assertEqual(self.res.paths, [
            "evil.exe[2000]",
            "evil.exe[2000] -> cmd.exe[2100]",
            "evil.exe[2000] -> cmd.exe[2100] -> whoami.exe[2200]",
            "evil.exe[2000] ~> inject:notepad.exe[3000]",
            "evil.exe[2000] => file-run:stage2.exe[5000]",
        ])

    def test_unrelated_process_not_included(self):
        self.assertFalse(any("chrome" in r["Image"] for r in self.res.rows))

    def test_injected_process_only_after_injection(self):
        notepad = [r for r in self.res.rows if r["ProcessId"] == "3000"]
        self.assertEqual([r["EventRecordID"] for r in notepad], ["106"])   # not the 09:59 one (100)

    def test_columns(self):
        cols = self.res.cols
        self.assertEqual(cols[:len(process_tree.EXTRA_COLS)], process_tree.EXTRA_COLS)
        fixed = cols[len(process_tree.EXTRA_COLS):][:len(process_tree.FIXED_COLS)]
        self.assertEqual(fixed, process_tree.FIXED_COLS)
        data = cols[len(process_tree.EXTRA_COLS) + len(process_tree.FIXED_COLS):]
        self.assertEqual(data, sorted(data))
        self.assertIn("CommandLine", data)

    def test_rows_sorted_by_time_and_local_time(self):
        times = [r["TimeCreatedUTC"] for r in self.res.rows]
        self.assertEqual(times, sorted(times))
        first = self.res.rows[0]
        self.assertEqual(first["TimeCreatedUTC"], "2024-01-01T10:00:00.000000")
        self.assertEqual(first["TimeCreatedLocal"], "2024-01-01T13:00:00.000000")   # default +3
        self.assertEqual(first["Source"], "sample_events.xml")
        self.assertEqual(first["Provider"], "Microsoft-Windows-Sysmon")

    def test_nodes_file(self):
        stage2 = self.res.nodes[-1]
        self.assertEqual(stage2["TreeLink"], "file-run")
        self.assertEqual(stage2["TreeLinkDetail"], r"C:\Users\Public\stage2.exe")
        self.assertEqual(stage2["CommandLine"], r"C:\Users\Public\stage2.exe --run")
        self.assertEqual(self.res.nodes[0]["EventIDs"], "1x1 8x1 11x1")


class Options(unittest.TestCase):
    def test_links_spawn_only(self):
        run = Run(SAMPLE, "--match", "evil.exe", "--links", "spawn")
        self.assertEqual(len(run.nodes), 3)
        self.assertEqual({n["TreeLink"] for n in run.nodes}, {"match", "spawn"})

    def test_by_guid(self):
        run = Run(SAMPLE, "--match", "evil.exe", "--by-guid")
        self.assertEqual(len(run.nodes), 5)
        self.assertEqual(run.nodes[0]["ProcessGuid"], "{aaaaaaaa-0000-0000-2000-000000000000}")

    def test_match_fields(self):
        # cmd.exe mentions evil.exe only as ParentImage -> with --match-fields Image
        # it is not a starting point, but it still joins the tree as a child
        run = Run(SAMPLE, "--match", "evil.exe", "--match-fields", "Image")
        self.assertIn("Starting processes", run.stdout)
        starts = run.stdout.split("Starting processes", 1)[1].split("Process tree", 1)[0]
        self.assertNotIn("cmd.exe", starts)
        self.assertEqual(len(run.nodes), 5)

    def test_match_by_pid(self):
        run = Run(SAMPLE, "--match", "2100", "--match-fields", "ProcessId")
        self.assertEqual(run.paths, ["cmd.exe[2100]", "cmd.exe[2100] -> whoami.exe[2200]"])

    def test_tz_offset(self):
        run = Run(SAMPLE, "--match", "evil.exe", "--tz-offset", "0")
        self.assertEqual(run.rows[0]["TimeCreatedLocal"], run.rows[0]["TimeCreatedUTC"])

    def test_no_match_exits(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()):
            process_tree.main([SAMPLE, "--match", "no-such-thing.exe", "-o", os.devnull])


class InputFormats(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        with open(SAMPLE, encoding="utf-8") as fh:
            self.events = re.findall(r"<Event .*?</Event>", fh.read(), re.S)

    def tearDown(self):
        self.tmp.cleanup()

    def write(self, name, text, encoding="utf-8"):
        path = os.path.join(self.tmp.name, name)
        with open(path, "w", encoding=encoding) as fh:
            fh.write(text)
        return path

    def test_bare_events_utf16(self):
        """wevtutil-style output: no root element, UTF-16"""
        path = self.write("bare.xml", "\r\n".join(self.events), encoding="utf-16")
        run = Run(path, "--match", "evil.exe")
        self.assertEqual(len(run.nodes), 5)

    def test_folder_and_duplicates(self):
        """a folder is read as all *.xml in it; events in two files count once"""
        self.write("a.xml", "<Events>" + "".join(self.events[:6]) + "</Events>")
        self.write("b.xml", "<Events>" + "".join(self.events[3:]) + "</Events>")
        run = Run(self.tmp.name, "--match", "evil.exe")
        self.assertEqual(len(run.nodes), 5)
        ids = [r["EventRecordID"] for r in run.rows]
        self.assertEqual(len(ids), len(set(ids)))

    def test_bad_xml_exits(self):
        path = self.write("bad.xml", "<Events><Event><System>")
        with self.assertRaises(SystemExit), contextlib.redirect_stdout(io.StringIO()):
            process_tree.main([path, "--match", "x", "-o", os.devnull])


if __name__ == "__main__":
    unittest.main()
