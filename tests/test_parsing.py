"""Time formats and handoff links - run with:  python -m unittest"""
import contextlib
import csv
import datetime as dt
import io
import os
import sys
import tempfile
import unittest
from xml.sax.saxutils import escape

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import process_tree  # noqa: E402


class ParseTime(unittest.TestCase):
    def test_formats(self):
        want = dt.datetime(2023, 6, 18, 11, 11, 56, 520746)
        for s in ("2023-06-18T11:11:56.5207461Z",        # wevtutil / Get-WinEvent
                  "2023-06-18 11:11:56.520746+00:00",     # python-evtx
                  "2023-06-18T11:11:56.520746",
                  "2023-06-18 14:11:56.520746+03:00",     # local time with offset -> UTC
                  "2023-06-18T08:11:56.520746-0300"):
            self.assertEqual(process_tree.parse_time(s), want, s)

    def test_no_fraction_and_bad(self):
        self.assertEqual(process_tree.parse_time("2023-06-18T11:11:56Z"), dt.datetime(2023, 6, 18, 11, 11, 56))
        self.assertIsNone(process_tree.parse_time("yesterday"))
        self.assertIsNone(process_tree.parse_time(""))


def event(rec, t, eid, **data):
    fields = "".join(f'<Data Name="{k}">{escape(v)}</Data>' for k, v in data.items())
    return (f'<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System>'
            f'<Provider Name="Microsoft-Windows-Sysmon" /><EventID Qualifiers="">{eid}</EventID>'
            f'<TimeCreated SystemTime="2024-01-01 10:00:{t:02d}.000000+00:00" />'
            f'<EventRecordID>{rec}</EventRecordID><Channel>Microsoft-Windows-Sysmon/Operational</Channel>'
            f'<Computer>PC</Computer></System><EventData>{fields}</EventData></Event>')


def tree(events, match):
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "ev.xml")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write("<Events>" + "".join(events) + "</Events>")
        out = os.path.join(tmp, "t.csv")
        with contextlib.redirect_stdout(io.StringIO()):
            process_tree.main([path, "--match", match, "--match-fields", "Image", "-o", out])
        with open(os.path.join(tmp, "t_nodes.csv"), encoding="utf-8-sig") as fh:
            return [r["TreePath"] for r in csv.DictReader(fh)]


SYS32 = r"C:\Windows\System32\cmd.exe"
WOW64 = r"C:\Windows\SysWOW64\cmd.exe"


class Handoff(unittest.TestCase):
    def test_own_program_path_is_not_a_handoff(self):
        """32-bit cmd.exe with command line 'C:\\WINDOWS\\system32\\cmd.exe' must not
        adopt an unrelated 64-bit cmd.exe that the user opened from explorer"""
        paths = tree([
            event(1, 0, 1, ProcessId="200", Image=r"D:\evil.exe", CommandLine=r"D:\evil.exe",
                  ParentProcessId="100"),
            event(2, 1, 1, ProcessId="300", Image=WOW64, CommandLine=r"C:\WINDOWS\system32\cmd.exe",
                  ParentProcessId="200"),
            event(3, 5, 1, ProcessId="400", Image=SYS32, CommandLine=r'"C:\WINDOWS\system32\cmd.exe" ',
                  ParentProcessId="999", ParentImage=r"C:\Windows\explorer.exe"),
        ], "evil.exe")
        self.assertEqual(paths, ["evil.exe[200]", "evil.exe[200] -> cmd.exe[300]"])

    def test_scheduled_task_is_a_handoff(self):
        paths = tree([
            event(1, 0, 1, ProcessId="200", Image=r"D:\evil.exe", CommandLine=r"D:\evil.exe",
                  ParentProcessId="100"),
            event(2, 1, 1, ProcessId="300", Image=r"C:\Windows\System32\schtasks.exe",
                  CommandLine=r'schtasks /create /tn upd /tr "C:\Users\Public\payload.exe -q" /sc once',
                  ParentProcessId="200"),
            event(3, 9, 1, ProcessId="500", Image=r"C:\Users\Public\payload.exe",
                  CommandLine=r"C:\Users\Public\payload.exe -q", ParentProcessId="888"),
        ], "evil.exe")
        self.assertEqual(paths[-1], "evil.exe[200] -> schtasks.exe[300] => handoff:payload.exe[500]")


if __name__ == "__main__":
    unittest.main()
