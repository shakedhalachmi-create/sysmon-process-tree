#!/usr/bin/env python3
"""
process_tree.py - given Sysmon events exported as XML and a process (file name,
path, PID, GUID - any text), find every process it started, injected into,
talked to or handed a file to, recursively, and write all of their events.

Input: one or more XML files of Windows events, e.g.

    <Events>
      <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
        <System> ... <EventID>1</EventID> ... </System>
        <EventData> <Data Name="ProcessId">1234</Data> ... </EventData>
      </Event>
      ...
    </Events>

  (an <Events> root, or just <Event> elements one after another as printed by
  `wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml`; UTF-8 or UTF-16;
  files of any size - they are streamed). A folder is read as all *.xml in it.
  Events that appear in more than one file (same Computer, Channel and
  EventRecordID) are kept once.

Algorithm:
  1. take every event that contains the --match text anywhere in ANY field,
     even as part of a value (case-insensitive) -> their processes are the
     starting points
  2. from every process already in the tree, follow these links to new
     processes (choose with --links, default: all of them):
       spawn     EventID 1   it started the process (ParentProcessId/Guid)
       inject    EventID 8   CreateRemoteThread into the process
       access    EventID 10  opened the process with write/thread rights
                             (GrantedAccess has VM_WRITE 0x20 or
                             CREATE_THREAD 0x2; read-only access is ignored)
       pipe      EventID 17 -> 18   it created a named pipe and another
                             process connected to it afterwards
       file      EventID 11 -> 1/7  it wrote a file and later another process
                             was started from that file (file-run), loaded it
                             as a DLL (file-load), or got it as an argument
                             (file-arg: powershell -f x.ps1, cmd /c x.bat ...)
       registry  EventID 13 -> 1    it wrote a path into the registry (service
                             ImagePath, Run key...) and later a process was
                             started from that path
       handoff   EventID 1/13/20 -> 1   it handed a command to another launcher
                             and that exact command (or a non-system program it
                             names) ran later with a different parent:
                             schtasks /create /tr ..., sc create binPath= ...,
                             wmic process call create ..., a registry value it
                             wrote, or a WMI consumer that refers to a file it
                             wrote
       net       EventID 3 <-> 3    a network connection whose both ends are on
                             this host (same protocol/IPs/ports within 10 s)
       service   EventID 17/11 -> 13 by services.exe   a service was created
                             through the Service Control Manager whose
                             ImagePath names a pipe the process created within
                             60 s (getsystem: cmd.exe /c echo x > \\\\.\\pipe\\x)
                             or a file it wrote. The service is added as a node
                             'service:<name>' with its registry events, and
                             the process it ran (EventID 1 with that command,
                             if logged) is added under it as service-run.
  3. repeat until no new processes are found
  4. write every event that belongs to a process in the tree to a CSV

Usage:
    python process_tree.py all_events.xml --match "evil.exe"
    python process_tree.py logs_folder/ --match "evil.exe" --match-fields Image
    python process_tree.py a.xml b.xml --match 4242 --match-fields ProcessId
    python process_tree.py all_events.xml --match evil.exe --by-guid
    python process_tree.py all_events.xml --match evil.exe --links spawn

Time: every process "joins" the tree at a time (start point: its first matching
event; others: the time of the link). Events of a process that was pulled in by
inject / access / pipe / file / registry are kept only from that time on - so
for an injected explorer.exe you get what it did after the injection, not its
whole day. For spawned children this cut is applied in PID mode only.

PID reuse: Windows reuses PIDs. In PID mode a link is only accepted if it
happened after the source process joined the tree, which removes earlier owners
of a PID but not later ones. --by-guid uses Sysmon's ProcessGuid, unique per
process, and has no such issue.

Not visible in Sysmon and therefore not followed: COM/DCOM, RPC/ALPC, shared
memory, window messages, reading files or registry values written by the tree
(reads are not logged), and WMI method calls (EventIDs 19-21 carry no process
id; a WMI consumer is only linked when it names a file the tree wrote).

Output: process_tree_<match>.csv - every event of the tree, sorted by time:
        TreeRoot, TreePath, TreeDepth, TreeParent, TreeLink, TreeLinkDetail,
        then the event itself (Computer, Channel, EventRecordID, EventID,
        TimeCreatedUTC, TimeCreatedLocal, ..., then every EventData field).
        TreeRoot = name of the tree (the root's file name; Root<n> if unknown,
        #2/#3 when two roots share a name). TreePath = the chain from the root,
        e.g.  evil.exe[1000] -> cmd.exe[1100] ~> inject:explorer.exe[2000]
          ->  created (spawned) by the previous process
          ~>  injected into / taken over by it (EventID 8 or 10)
          =>  started indirectly by it (pipe, file, registry, handoff, service)
          <>  talked to it over a local network connection
        process_tree_<match>_nodes.csv - one row per process, in tree order.
The tree itself is printed to the screen.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import glob
import os
import re
import sys
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict

__version__ = "1.0.0"

ALL_LINKS = ("spawn", "inject", "access", "pipe", "file", "registry", "handoff", "net", "service")
# PROCESS_CREATE_THREAD | PROCESS_VM_WRITE -> enough to run code in the target
ACCESS_MASK = 0x0002 | 0x0020
# separator in TreePath, by how the next process joined:
#   ->  created (spawned) by the previous one
#   ~>  injected into / taken over by the previous one (EventID 8, 10)
#   =>  started indirectly by the previous one (pipe, dropped file, registry)
#   <>  talked to it over a local network connection (both ends on this host)
ARROW = {"spawn": "->", "inject": "~>", "access": "~>", "pipe": "=>", "file-run": "=>",
         "file-load": "=>", "file-arg": "=>", "registry": "=>", "handoff": "=>", "net": "<>",
         "service": "=>", "service-run": "->"}
EXTRA_COLS = ["TreeRoot", "TreePath", "TreeDepth", "TreeParent", "TreeLink", "TreeLinkDetail"]
# event header fields, always first in the output (after the Tree* columns)
FIXED_COLS = [
    "Computer", "Channel", "EventRecordID", "EventID", "TimeCreatedUTC",
    "TimeCreatedLocal", "Provider", "Level", "Task", "Opcode", "Keywords",
    "ExecProcessID", "ExecThreadID", "UserSID", "Source",
]


# --------------------------------------------------------------------------- #
# reading the XML
# --------------------------------------------------------------------------- #
def local_name(tag: str) -> str:
    """'{namespace}Event' -> 'Event'"""
    return tag.rsplit("}", 1)[-1]


def detect_encoding(path: str) -> str:
    with open(path, "rb") as fh:
        head = fh.read(4)
    if head[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return "utf-16"
    if head[:3] == b"\xef\xbb\xbf":
        return "utf-8-sig"
    if len(head) >= 2 and head[0] == 0 and head[1] != 0:
        return "utf-16-be"
    if len(head) >= 2 and head[0] != 0 and head[1] == 0:
        return "utf-16-le"
    return "utf-8"


XML_DECL_RE = re.compile(r"^\s*<\?xml[^>]*\?>")


def iter_events(path: str, chunk_size: int = 1 << 20):
    """Yield every <Event> element of an XML file, streaming (constant memory).
    Works with an <Events> root as well as with bare <Event> elements one after
    another (wevtutil output), because the content is wrapped in a dummy root."""
    parser = ET.XMLPullParser(events=("end",))
    parser.feed("<_process_tree_root_>")
    with open(path, encoding=detect_encoding(path), errors="replace") as fh:
        first = True
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            if first:
                chunk, first = XML_DECL_RE.sub("", chunk, count=1), False
            parser.feed(chunk)
            for _, el in parser.read_events():
                if local_name(el.tag) == "Event":
                    yield el
                    el.clear()
    parser.feed("</_process_tree_root_>")
    parser.close()
    for _, el in parser.read_events():
        if local_name(el.tag) == "Event":
            yield el


TIME_RE = re.compile(r"^(\d{4}-\d\d-\d\d)[T ](\d\d:\d\d:\d\d)(?:\.(\d+))?\s*(Z|[+-]\d\d:?\d\d)?$", re.I)


def parse_time(s: str) -> dt.datetime | None:
    """SystemTime -> datetime (microseconds, naive UTC). Accepts
    '2023-06-20T07:33:22.4401622Z' (Windows) and
    '2023-06-18 11:11:56.520746+00:00' (python-evtx and other exporters)."""
    m = TIME_RE.match((s or "").strip())
    if not m:
        return None
    day, clock, frac, tz = m.groups()
    t = dt.datetime.strptime(f"{day}T{clock}", "%Y-%m-%dT%H:%M:%S")
    t = t.replace(microsecond=int((frac + "000000")[:6]) if frac else 0)
    if tz and tz.upper() != "Z":            # +03:00 -> subtract to get UTC
        sign = 1 if tz[0] == "+" else -1
        hh, mm = int(tz[1:3]), int(tz[-2:])
        t -= sign * dt.timedelta(hours=hh, minutes=mm)
    return t


def flatten(ev: ET.Element, tz_offset: float, source: str, intern) -> dict:
    """One <Event> -> one flat row: the System header fields + every Data field."""
    sysn = data_nodes = None
    for child in ev:
        name = local_name(child.tag)
        if name == "System":
            sysn = child
        elif name in ("EventData", "UserData"):
            data_nodes = (data_nodes or []) + [child]
    head = {local_name(c.tag): c for c in sysn} if sysn is not None else {}

    def txt(tag):
        n = head.get(tag)
        return intern((n.text or "").strip()) if n is not None else ""

    def attr(tag, a):
        n = head.get(tag)
        return intern(n.get(a, "")) if n is not None else ""

    t_utc = parse_time(attr("TimeCreated", "SystemTime"))
    row = {
        "Computer": txt("Computer"),
        "Channel": txt("Channel"),
        "EventRecordID": txt("EventRecordID"),
        "EventID": txt("EventID"),
        "TimeCreatedUTC": t_utc.isoformat(timespec="microseconds") if t_utc else "",
        "TimeCreatedLocal": (t_utc + dt.timedelta(hours=tz_offset)).isoformat(timespec="microseconds")
        if t_utc else "",
        "Provider": attr("Provider", "Name"),
        "Level": txt("Level"),
        "Task": txt("Task"),
        "Opcode": txt("Opcode"),
        "Keywords": txt("Keywords"),
        "ExecProcessID": attr("Execution", "ProcessID"),
        "ExecThreadID": attr("Execution", "ThreadID"),
        "UserSID": attr("Security", "UserID"),
        "Source": source,
    }
    for node in data_nodes or []:
        datas = [d for d in node.iter() if local_name(d.tag) == "Data"] or list(node.iter())[1:]
        for i, d in enumerate(datas):
            name = d.get("Name") or (local_name(d.tag) if local_name(d.tag) != "Data" else f"Data_{i}")
            if name in row:
                name = f"{name}_{i}"
            row[intern(name)] = intern((d.text or "").strip())
    return row


def expand_inputs(inputs: list[str]) -> list[str]:
    files = []
    for p in inputs:
        if os.path.isdir(p):
            found = sorted(glob.glob(os.path.join(p, "*.xml")) + glob.glob(os.path.join(p, "*.XML")))
            files += sorted(set(found))
        elif any(ch in p for ch in "*?["):
            files += sorted(glob.glob(p))
        elif os.path.isfile(p):
            files.append(p)
        else:
            sys.exit(f"[!] input not found: {p}")
    if not files:
        sys.exit("[!] no XML files found in: " + ", ".join(inputs))
    return files


def load_events(inputs: list[str], tz_offset: float, log=print) -> tuple[list[str], list[dict]]:
    """Read all XML files -> (column names, rows). Rows are sorted by
    Computer/Channel/EventRecordID; duplicates (same key) are kept once."""
    cache: dict[str, str] = {}

    def intern(s: str) -> str:            # repeated values share one string
        if len(s) > 256:
            return s
        return cache.setdefault(s, s)

    rows, seen, cols = [], set(), set()
    for path in expand_inputs(inputs):
        n = dups = 0
        src = os.path.basename(path)
        try:
            for ev in iter_events(path):
                r = flatten(ev, tz_offset, src, intern)
                key = (r["Computer"], r["Channel"], r["EventRecordID"])
                if r["EventRecordID"]:
                    if key in seen:
                        dups += 1
                        continue
                    seen.add(key)
                rows.append(r)
                cols.update(r)
                n += 1
                if n % 50000 == 0 and sys.stderr.isatty():
                    print(f"\r[i] {src}: {n} events ...", end="", file=sys.stderr, flush=True)
            if n >= 50000 and sys.stderr.isatty():
                print("\r" + " " * 60 + "\r", end="", file=sys.stderr, flush=True)
        except ET.ParseError as e:
            sys.exit(f"[!] {path} is not valid event XML ({e}) - after {n} events")
        log(f"[i] {path}: {n} events" + (f" ({dups} duplicates skipped)" if dups else ""))
    if not rows:
        sys.exit("[!] no <Event> elements found in the input")

    def rec(r):
        x = r["EventRecordID"]
        return int(x) if x.isdigit() else -1

    rows.sort(key=lambda r: (r["Computer"], r["Channel"], rec(r)))
    rows.sort(key=lambda r: r["TimeCreatedUTC"])      # stable: ties keep record order
    return FIXED_COLS + sorted(cols - set(FIXED_COLS)), rows


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def norm(s: str) -> str:
    return (s or "").strip().lower()


def get(r: dict, *names: str) -> str:
    """First non-empty value among field names (Sysmon spells some fields
    differently per EventID, e.g. SourceProcessGuid vs SourceProcessGUID)."""
    for n in names:
        v = (r.get(n) or "").strip()
        if v:
            return v
    return ""


def is_ancestor(a: str, b: str, parent_of: dict) -> bool:
    """True if a is b or one of b's ancestors (prevents cycles)."""
    while b:
        if b == a:
            return True
        b = parent_of.get(b, "")
    return False


def access_mask(s: str) -> int:
    try:
        return int(s, 16) if s.lower().startswith("0x") else int(s)
    except ValueError:
        return 0


def seconds_between(a: str, b: str) -> float:
    try:
        return (dt.datetime.fromisoformat(a) - dt.datetime.fromisoformat(b)).total_seconds()
    except ValueError:
        return 0.0


def norm_cmd(s: str) -> str:
    """lower case, no quotes, single spaces - so 'a  "b"' and 'A b' compare equal"""
    return re.sub(r"\s+", " ", (s or "").replace('"', " ").replace("'", " ")).strip().lower()


ARGV0_RE = re.compile(r'^\s*("[^"]*"|\S+)')   # the program part of a command line
PATH_RE = re.compile(r"[a-z]:\\[^\"'<>|*?\r\n]*?\.(?:exe|dll|bat|cmd|ps1|vbs|js|scr|com)\b", re.I)
LINK_PRIO = {k: i for i, k in enumerate(("spawn", "service-run", "inject", "access", "service", "file-run",
                                         "registry", "handoff", "file-arg", "pipe", "net", "file-load"))}
NET_WINDOW = 10          # seconds between the two ends of a local connection
MIN_CMD = 12             # shortest command line accepted for a "handoff" match
SYSTEM_DIRS = ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\", "c:\\windows\\winsxs\\")
SVC_RE = re.compile(r"\\services\\([^\\]+)(?:\\(.*))?$", re.I)
SVC_WINDOW = 60          # seconds between the pipe and the service that connects to it


def sort_edges(edges: dict) -> None:
    """by time; on a tie prefer the most direct link (spawn first)"""
    for lst in edges.values():
        lst.sort(key=lambda e: (e[0], LINK_PRIO.get(e[2], 99)))


# --------------------------------------------------------------------------- #
# links between processes
# --------------------------------------------------------------------------- #
def build_edges(rows: list[dict], by_guid: bool, links: set) -> dict[str, list[tuple]]:
    """source process -> [(time, target process, kind, target image, detail)]"""
    sfx = "Guid" if by_guid else "Id"
    pid = lambda r: get(r, "Process" + sfx)
    edges: dict[str, list[tuple]] = defaultdict(list)
    started_from: dict[str, list[tuple]] = defaultdict(list)   # path -> [(time, proc, image)] EventID 1
    loaded_by: dict[str, list[tuple]] = defaultdict(list)      # path -> [(time, proc, image)] EventID 7
    pipe_conn: dict[str, list[tuple]] = defaultdict(list)      # pipe -> [(time, proc, image)] EventID 18
    for r in rows:
        eid, t = r.get("EventID", "").strip(), r["TimeCreatedUTC"]
        if eid == "1":
            if "spawn" in links:
                par = get(r, "ParentProcess" + sfx, "ParentProcess" + sfx.upper())
                if par and pid(r):
                    edges[par].append((t, pid(r), "spawn", r.get("Image", ""), ""))
            if r.get("Image"):
                started_from[norm(r["Image"])].append((t, pid(r), r["Image"]))
        elif eid == "7" and r.get("ImageLoaded"):
            loaded_by[norm(r["ImageLoaded"])].append((t, pid(r), r.get("Image", "")))
        elif eid == "18" and r.get("PipeName"):
            pipe_conn[norm(r["PipeName"])].append((t, pid(r), r.get("Image", "")))
        elif eid in ("8", "10"):
            kind = "inject" if eid == "8" else "access"
            if kind not in links:
                continue
            if kind == "access" and not access_mask(r.get("GrantedAccess", "")) & ACCESS_MASK:
                continue
            src = get(r, "SourceProcess" + sfx, "SourceProcess" + sfx.upper())
            dst = get(r, "TargetProcess" + sfx, "TargetProcess" + sfx.upper())
            if src and dst and src != dst:
                detail = r.get("GrantedAccess", "") if kind == "access" else r.get("StartFunction", "")
                edges[src].append((t, dst, kind, get(r, "TargetImage"), detail))

    for r in rows:
        eid, t, src = r.get("EventID", "").strip(), r["TimeCreatedUTC"], pid(r)
        if not src:
            continue
        if eid == "17" and "pipe" in links and r.get("PipeName"):
            for ct, cp, cimg in pipe_conn.get(norm(r["PipeName"]), []):
                if ct >= t and cp and cp != src:
                    edges[src].append((ct, cp, "pipe", cimg, r["PipeName"]))
        elif eid == "11" and "file" in links and r.get("TargetFilename"):
            f = norm(r["TargetFilename"])
            for ct, cp, cimg in started_from.get(f, []):
                if ct >= t and cp and cp != src:
                    edges[src].append((ct, cp, "file-run", cimg, r["TargetFilename"]))
            for ct, cp, cimg in loaded_by.get(f, []):
                if ct >= t and cp and cp != src:
                    edges[src].append((ct, cp, "file-load", cimg, r["TargetFilename"]))
        elif eid == "13" and "registry" in links and r.get("Details"):
            for path in {norm(p) for p in PATH_RE.findall(r["Details"])}:
                for ct, cp, cimg in started_from.get(path, []):
                    if ct >= t and cp and cp != src:
                        edges[src].append((ct, cp, "registry", cimg, r.get("TargetObject", "")))
    # local network: both ends of the same TCP/UDP connection are on this host
    # (Sysmon logs the client with Initiated=true and the server with false)
    if "net" in links:
        conns: dict[tuple, list[tuple]] = defaultdict(list)
        for r in rows:
            if r.get("EventID", "").strip() != "3" or not pid(r):
                continue
            key = (norm(r.get("Protocol")), r.get("SourceIp", "").strip(), r.get("SourcePort", "").strip(),
                   r.get("DestinationIp", "").strip(), r.get("DestinationPort", "").strip())
            if key[2] and key[4]:
                conns[key].append((r["TimeCreatedUTC"], pid(r), r.get("Image", "")))
        for (proto, sip, sport, dip, dport), ends in conns.items():
            if len({e[1] for e in ends}) < 2:
                continue
            detail = f"{proto} {sip}:{sport} -> {dip}:{dport}"
            for ta, pa, ia in ends:
                for tb, pb, ib in ends:
                    if pa != pb and abs(seconds_between(ta, tb)) <= NET_WINDOW:
                        edges[pa].append((max(ta, tb), pb, "net", ib, detail))
    sort_edges(edges)
    return edges


def make_text_links(rows: list[dict], pid, by_guid: bool, links: set):
    """Links found by text, computed only for processes that are in the tree:
      file-arg  it wrote a file and later a process got that file as an argument
                (powershell -f x.ps1, cmd /c x.bat, python x.py, rundll32 x.dll ...)
      handoff   it handed a command to another launcher and that command ran later:
                its own command line (schtasks /create /tr ..., sc create binPath=...,
                wmic process call create ..., reg add ...\\Run ...), a value it wrote to
                the registry (EventID 13), or a WMI consumer (EventID 20) that refers
                to a file it wrote."""
    sfx = "Guid" if by_guid else "Id"
    starts = [r for r in rows if r.get("EventID", "").strip() == "1" and pid(r)]
    start_cmd = {id(r): norm_cmd(r.get("CommandLine", "")) for r in starts}
    by_proc: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        if pid(r):
            by_proc[pid(r)].append(r)
    wmi = [r for r in rows if r.get("EventID", "").strip() == "20" and r.get("Destination")]

    def parent(r: dict) -> str:
        return get(r, "ParentProcess" + sfx, "ParentProcess" + sfx.upper())

    def text_links(p: str) -> list[tuple]:
        out = []
        own = by_proc.get(p, [])
        image = norm(next((r.get("Image", "") for r in own if r.get("Image")), ""))
        written = [(r["TimeCreatedUTC"], norm(r["TargetFilename"]), r["TargetFilename"])
                   for r in own if r.get("EventID", "").strip() == "11" and r.get("TargetFilename")]
        if "file" in links:
            for t, f, f_orig in written:
                for c in starts:
                    if c["TimeCreatedUTC"] >= t and pid(c) != p and parent(c) != p \
                            and f in start_cmd[id(c)] and norm(c.get("Image")) != f:
                        out.append((c["TimeCreatedUTC"], pid(c), "file-arg", c.get("Image", ""), f_orig))
        if "handoff" in links:
            texts = []   # (time, normalised text, detail)
            for r in own:
                eid = r.get("EventID", "").strip()
                if eid == "1" and pid(r) == p and r.get("CommandLine"):
                    # only the arguments: a command it hands over is in its
                    # arguments; the program's own path is not a handoff
                    args_text = norm_cmd(ARGV0_RE.sub("", r["CommandLine"], count=1))
                    if args_text:
                        texts.append((r["TimeCreatedUTC"], args_text, "cmd: " + r["CommandLine"][:120]))
                elif eid == "13" and r.get("Details"):
                    texts.append((r["TimeCreatedUTC"], norm_cmd(r["Details"]),
                                  f"reg: {r.get('TargetObject', '')} = {r['Details'][:80]}"))
            for w in wmi:
                d = norm_cmd(w["Destination"])
                if any(f in d for _, f, _ in written):
                    texts.append((w["TimeCreatedUTC"], d, f"wmi: {w.get('Name', '')} = {w['Destination'][:80]}"))
            for t, text, detail in texts:
                for c in starts:
                    if c["TimeCreatedUTC"] < t or pid(c) == p or parent(c) == p:
                        continue
                    cimg = norm(c.get("Image"))
                    if cimg == image:          # same program run again (e.g. double click twice)
                        continue
                    ccmd = start_cmd[id(c)]
                    by_cmd = len(ccmd) >= MIN_CMD and ccmd in text
                    by_img = cimg and not cimg.startswith(SYSTEM_DIRS) and cimg in text
                    if by_cmd or by_img:
                        out.append((c["TimeCreatedUTC"], pid(c), "handoff", c.get("Image", ""), detail))
        return out

    return text_links


def make_service_links(rows: list[dict], pid, links: set):
    """Services created through the Service Control Manager (the registry is
    written by services.exe, not by the requesting process, so Sysmon never
    shows who asked for them). A service is tied to a tree process when its
    ImagePath names a pipe that process created (getsystem: 'cmd.exe /c echo x
    > \\\\.\\pipe\\x') or a file that process wrote. The service becomes its own
    node 'svc:<name>@<time>' holding the service's registry events, and the
    process the service started (EventID 1 with that command) hangs under it."""
    if "service" not in links:
        return (lambda p, since: []), {}, {}
    by_name: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        if r.get("EventID", "").strip() in ("12", "13") and r.get("TargetObject"):
            m = SVC_RE.search(r["TargetObject"])
            if m and norm(r.get("Image", "")).endswith("\\services.exe"):
                by_name[m.group(1).lower()].append(r)
    services = []        # (time, svc id, name, image path)
    owner: dict[int, str] = {}   # id(row) -> svc id
    for name, rs in by_name.items():
        for r in rs:
            m = SVC_RE.search(r["TargetObject"])
            if r.get("EventID", "").strip() == "13" and (m.group(2) or "").lower() == "imagepath" and r.get("Details"):
                t = r["TimeCreatedUTC"]
                sid = f"svc:{m.group(1)}@{t[:19]}"
                services.append((t, sid, m.group(1), r["Details"]))
                for x in rs:
                    if -5 <= seconds_between(x["TimeCreatedUTC"], t) <= 120:
                        owner.setdefault(id(x), sid)
    info = {sid: (name, path) for _, sid, name, path in services}
    starts = [r for r in rows if r.get("EventID", "").strip() == "1" and pid(r)]
    by_proc: dict[str, list[dict]] = defaultdict(list)
    for r in rows:
        if pid(r) and r.get("EventID", "").strip() in ("11", "17"):
            by_proc[pid(r)].append(r)

    def service_links(p: str, since: str) -> list[tuple]:
        out = []
        if p in info:                          # a service node -> the process it ran
            name, path = info[p]
            np, t0 = norm_cmd(path), p.split("@", 1)[1]
            for c in starts:
                if c["TimeCreatedUTC"][:19] < t0:
                    continue
                cc, ci = norm_cmd(c.get("CommandLine", "")), norm(c.get("Image", ""))
                if (cc and (cc == np or np in cc)) or (ci and ci in np and not ci.startswith(SYSTEM_DIRS)):
                    out.append((c["TimeCreatedUTC"], pid(c), "service-run", c.get("Image", ""), path))
            return out
        for r in by_proc.get(p, []):
            if r["TimeCreatedUTC"] < since:
                continue
            if r["EventID"].strip() == "17" and r.get("PipeName"):
                key = norm(r["PipeName"]).lstrip("\\")
                for t, sid, name, path in services:
                    if key and key in norm(path) and abs(seconds_between(t, r["TimeCreatedUTC"])) <= SVC_WINDOW:
                        out.append((t, sid, "service", path, f"getsystem: pipe {r['PipeName']} -> service {name}"))
            elif r["EventID"].strip() == "11" and r.get("TargetFilename"):
                f = norm(r["TargetFilename"])
                for t, sid, name, path in services:
                    if f in norm(path) and t >= r["TimeCreatedUTC"]:
                        out.append((t, sid, "service", path, f"service {name} runs {r['TargetFilename']}"))
        return out

    return service_links, owner, info


# --------------------------------------------------------------------------- #
# main
# --------------------------------------------------------------------------- #
def parse_args(argv=None):
    ap = argparse.ArgumentParser(prog="process_tree.py", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="+", metavar="XML",
                    help="Sysmon event XML file(s), or folder(s) with *.xml files")
    ap.add_argument("-m", "--match", required=True,
                    help="text to look for in any field of an event (substring, case-insensitive); "
                         "every process that has such an event is a starting point, "
                         "e.g. a file name (evil.exe), a path, a PID or a ProcessGuid")
    ap.add_argument("--match-fields", "--match-cols", dest="match_fields",
                    help="comma-separated fields to search for --match (default: all fields). "
                         "e.g. --match-fields Image  -> only processes that ARE the file, not ones that "
                         "touched it (Explorer deleting its Zone.Identifier, Edge downloading it...)")
    ap.add_argument("--by-guid", action="store_true", help="link processes by ProcessGuid instead of ProcessId")
    ap.add_argument("--links", default=",".join(ALL_LINKS),
                    help=f"comma-separated link types to follow (default: {','.join(ALL_LINKS)})")
    ap.add_argument("--tz-offset", type=float, default=3.0,
                    help="hours to add to UTC for the TimeCreatedLocal column and the screen output "
                         "(default 3 = Israel summer time; 0 = keep UTC)")
    ap.add_argument("-o", "--output", help="output CSV name (default process_tree_<match>.csv)")
    ap.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return ap.parse_args(argv)


def main(argv=None) -> int:
    for stream in (sys.stdout, sys.stderr):     # never crash on odd characters in a console
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    args = parse_args(argv)
    links = {x.strip().lower() for x in args.links.split(",") if x.strip()}
    if links - set(ALL_LINKS):
        sys.exit(f"[!] unknown link type(s): {', '.join(sorted(links - set(ALL_LINKS)))} - "
                 f"choose from {', '.join(ALL_LINKS)}")

    cols, rows = load_events(args.inputs, args.tz_offset)
    print(f"[i] {len(rows)} events loaded")

    id_col = "ProcessGuid" if args.by_guid else "ProcessId"
    use_time = not args.by_guid
    sfx = "Guid" if args.by_guid else "Id"

    def pid(r: dict) -> str:
        # EventID 8/10 have no ProcessId: the acting process is the Source one
        return get(r, id_col, "SourceProcess" + sfx, "SourceProcess" + sfx.upper())

    # ---- step 1: starting processes ----------------------------------------
    needle = norm(args.match)
    search_cols = cols
    if args.match_fields:
        by_lower = {c.lower(): c for c in cols}
        wanted = [x.strip() for x in args.match_fields.split(",") if x.strip()]
        missing = [x for x in wanted if x.lower() not in by_lower]
        if missing:
            sys.exit(f"[!] --match-fields: no such field(s) in the events: {', '.join(missing)}")
        search_cols = [by_lower[x.lower()] for x in wanted]
        print(f"[i] searching '{args.match}' only in: {', '.join(search_cols)}")
    joined: dict[str, str] = {}     # process -> time it joined the tree
    depth: dict[str, int] = {}
    parent_of: dict[str, str] = {}
    image_of: dict[str, str] = {}
    link_of: dict[str, tuple[str, str]] = {}   # process -> (kind, detail)
    root_hits: dict[str, Counter] = defaultdict(Counter)
    for r in rows:
        p = pid(r)
        if not p:
            continue
        hit_cols = [c for c in search_cols if needle in norm(r.get(c, ""))]
        if not hit_cols:
            continue
        root_hits[p].update(hit_cols)
        img = get(r, "Image", "SourceImage")
        if p not in depth:
            depth[p], parent_of[p], image_of[p], joined[p] = 0, "", img, r["TimeCreatedUTC"]
            link_of[p] = ("match", "")
        elif not image_of[p]:
            image_of[p] = img
    if not depth:
        sys.exit(f"[!] no event mentions {args.match}")
    print(f"\nStarting processes (have an event mentioning '{args.match}'):")
    for p in sorted(depth, key=lambda x: joined[x]):
        hits = ", ".join(f"{c} x{n}" for c, n in root_hits[p].most_common())
        print(f"  {p}  {image_of[p]}  <- matched in: {hits}")
    print()

    edges = build_edges(rows, args.by_guid, links)
    text_links = make_text_links(rows, pid, args.by_guid, links)
    service_links, svc_owner, svc_info = make_service_links(rows, pid, links)

    # ---- steps 2-3: follow links until nothing new -------------------------
    frontier, rejected = list(depth), 0
    while frontier:
        nxt = []
        for p in frontier:
            out_links = {p: edges.get(p, []) + text_links(p) + service_links(p, joined[p])}
            sort_edges(out_links)
            for t, c, kind, img, detail in out_links[p]:
                if c == p or (c in depth and parent_of[c]):
                    continue
                if t < joined[p]:
                    if use_time or kind != "spawn":
                        rejected += 1      # happened before the source joined the tree
                        continue
                if c in depth:             # a start point that is really linked from another tree process
                    if not is_ancestor(c, p, parent_of):
                        parent_of[c], link_of[c] = p, (kind, detail)
                        joined[c] = min(joined[c], t)
                    continue
                depth[c], parent_of[c], image_of[c], joined[c] = 0, p, img, t
                link_of[c] = (kind, detail)
                nxt.append(c)
        frontier = nxt
    # a process reached first through an indirect link (file, handoff ...) whose
    # real parent (EventID 1) is also in the tree goes back under that parent:
    # the direct parent/child relation always wins
    spawn_parent: dict[str, tuple[str, str]] = {}
    for r in rows:
        if r.get("EventID", "").strip() == "1" and pid(r):
            par = get(r, "ParentProcess" + sfx, "ParentProcess" + sfx.upper())
            if par and pid(r) not in spawn_parent:
                spawn_parent[pid(r)] = (par, r["TimeCreatedUTC"])
    for c in list(depth):
        if link_of[c][0] in ("match", "spawn") or c not in spawn_parent:
            continue
        sp, t = spawn_parent[c]
        if sp in depth and sp != parent_of[c] and not is_ancestor(c, sp, parent_of) \
                and (not use_time or t >= joined[sp]):
            parent_of[c], link_of[c], joined[c] = sp, ("spawn", ""), min(joined[c], t)
    # likewise a process run by a service that is in the tree goes under that service
    for s in [x for x in depth if x in svc_info]:
        for t, c, kind, img, detail in service_links(s, joined[s]):
            if c in depth and link_of[c][0] not in ("match", "spawn", "service-run") \
                    and not is_ancestor(c, s, parent_of):
                parent_of[c], link_of[c], joined[c] = s, (kind, detail), min(joined[c], t)
    for c in depth:
        d, x = 0, c
        while parent_of[x]:
            d, x = d + 1, parent_of[x]
        depth[c] = d
    for r in rows:            # fill images for processes linked without one
        p = pid(r)
        if p in image_of and not image_of[p] and get(r, "Image", "SourceImage"):
            image_of[p] = get(r, "Image", "SourceImage")

    # ---- names and paths ---------------------------------------------------
    real_pid: dict[str, str] = {}      # tree key -> plain ProcessId (for labels in GUID mode)
    guid_of: dict[str, str] = {}       # tree key -> ProcessGuid (for the nodes file)
    for r in rows:
        p = pid(r)
        if p in depth:
            if p not in real_pid:
                real_pid[p] = get(r, "ProcessId", "SourceProcessId") or p
            if p not in guid_of:
                g = get(r, "ProcessGuid", "SourceProcessGuid", "SourceProcessGUID")
                if g:
                    guid_of[p] = g
    kids = defaultdict(list)
    for c, p in parent_of.items():
        if p:
            kids[p].append(c)
    for p in kids:
        kids[p].sort(key=lambda x: joined[x])
    roots = sorted((p for p in depth if not parent_of[p]), key=lambda x: joined[x])

    def short(p: str) -> str:
        return re.split(r"[\\/]", image_of.get(p) or "")[-1]

    def label(p: str) -> str:
        if p in svc_info:                      # a service node has no PID of its own
            return f"service:{svc_info[p][0]}"
        kind = link_of[p][0]
        pre = "" if kind in ("match", "spawn", "service-run") else f"{kind}:"
        return f"{pre}{short(p) or '?'}[{real_pid.get(p, p)}]"

    # root name: the executable's file name (short, meaningful); an arbitrary
    # Root<n> when the image is unknown; #2, #3 ... when two roots share a name
    root_name: dict[str, str] = {}
    seen = Counter()
    for n, p in enumerate(roots, 1):
        name = short(p) or f"Root{n}"
        seen[name] += 1
        root_name[p] = name if seen[name] == 1 else f"{name}#{seen[name]}"
    tree_root: dict[str, str] = {}
    tree_path: dict[str, str] = {}
    order: list[str] = []              # depth-first order, for the nodes file

    def walk(p: str, root: str, prefix: str) -> None:
        tree_root[p] = root_name[root]
        if prefix:
            tree_path[p] = f"{prefix} {ARROW.get(link_of[p][0], '=>')} {label(p)}"
        else:
            tree_path[p] = f"{root_name[root]}[{real_pid.get(p, p)}]"
        order.append(p)
        for c in kids[p]:
            walk(c, root, tree_path[p])

    for p in roots:
        walk(p, p, "")

    # ---- step 4: every event of every tree process -------------------------
    def keep(r: dict, p: str) -> bool:
        if r["TimeCreatedUTC"] >= joined[p]:
            return True
        return not use_time and link_of[p][0] in ("match", "spawn")

    def node_of(r: dict) -> str:
        """tree node an event belongs to: a service node for the registry
        events of a linked service, otherwise the acting process"""
        sid = svc_owner.get(id(r))
        return sid if sid in depth else pid(r)

    out_rows = []
    for r in rows:
        p = node_of(r)
        if p in depth and (p in svc_info or keep(r, p)):
            kind, detail = link_of[p]
            out_rows.append(dict(r, TreeRoot=tree_root[p], TreePath=tree_path[p], TreeDepth=depth[p],
                                 TreeParent=parent_of[p], TreeLink=kind, TreeLinkDetail=detail, _node=p))

    base = re.sub(r"[^\w.-]+", "_", args.match).strip("_") or "match"
    if base.lower().endswith(".exe"):
        base = base[:-4]
    out = args.output or f"process_tree_{base}.csv"
    nodes_out = os.path.splitext(out)[0] + "_nodes.csv"
    for f in (out, nodes_out):
        try:
            open(f, "a").close()
        except PermissionError:
            sys.exit(f"[!] cannot write {f} - is it open in Excel? Close it, or use -o other_name.csv")
    with open(out, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=EXTRA_COLS + cols, extrasaction="ignore")
        w.writeheader()
        w.writerows(out_rows)

    offset = dt.timedelta(hours=args.tz_offset)

    def local(t: str) -> str:
        try:
            return (dt.datetime.fromisoformat(t) + offset).isoformat(timespec="milliseconds")
        except ValueError:
            return t

    # ---- nodes file: one row per process, in tree order --------------------
    created = {}
    for r in out_rows:
        if r.get("EventID") == "1":
            created.setdefault(r["_node"], r)
    n_records = Counter(r["_node"] for r in out_rows)
    eids: dict[str, Counter] = defaultdict(Counter)
    for r in out_rows:
        eids[r["_node"]][r.get("EventID", "")] += 1
    with open(nodes_out, "w", encoding="utf-8-sig", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["TreeRoot", "TreePath", "TreeDepth", "TreeLink", "TreeLinkDetail", "ProcessId",
                    "ProcessGuid", "Image", "CommandLine", "JoinedLocal", "Records", "EventIDs"])
        for p in order:
            r = created.get(p, {})
            w.writerow([tree_root[p], tree_path[p], depth[p], link_of[p][0], link_of[p][1],
                        "" if p in svc_info else real_pid.get(p, p),
                        "" if p in svc_info else guid_of.get(p, p if args.by_guid else ""),
                        image_of[p], r.get("CommandLine", ""), local(joined[p]), n_records[p],
                        " ".join(f"{e}x{n}" for e, n in
                                 sorted(eids[p].items(), key=lambda x: int(x[0]) if x[0].isdigit() else 999))])

    # ---- print the tree ----------------------------------------------------
    def show(p: str, indent: str) -> None:
        r = created.get(p, {})
        kind, detail = link_of[p]
        tag = "" if kind in ("match", "spawn") else f"[{kind}{': ' + detail if detail else ''}] "
        print(f"{indent}{tag}{p}  {image_of[p]}  [{local(joined[p])}]")
        if r.get("CommandLine"):
            print(f"{indent}    cmd: {r['CommandLine']}")
        for c in kids[p]:
            show(c, indent + "    ")

    print(f"Process tree from events mentioning '{args.match}'  "
          f"(linked by {id_col}; links: {','.join(l for l in ALL_LINKS if l in links)})")
    for p in roots:
        print(f"\n=== {root_name[p]} ===")
        show(p, "")
    print("\nPaths (column TreePath):")
    for p in order:
        print(f"  [{local(joined[p])}] {tree_path[p]}")
    kinds = Counter(link_of[p][0] for p in depth)
    print(f"\nroots: {len(roots)}   processes in tree: {len(depth)}  "
          f"({', '.join(f'{k} {n}' for k, n in kinds.most_common())})")
    print(f"events written: {len(out_rows)} -> {out}")
    print(f"one row per process -> {nodes_out}")
    if rejected:
        print(f"skipped {rejected} links that happened before their source joined the tree (PID reuse / ordering)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
