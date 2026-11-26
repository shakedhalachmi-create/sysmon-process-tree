# sysmon-process-tree

Give it a Sysmon event log exported as XML and a process (a file name, path,
PID or ProcessGuid). It finds **everything that process caused**, recursively:
the processes it started, the processes it injected into, the files it dropped
that were later run, the services it created, and so on. It writes every event
of those processes to a CSV and prints the tree.

```
=== evil.exe ===
2000  C:\Users\Public\Downloads\evil.exe  [2024-01-01T13:00:00.000]
    2100  C:\Windows\System32\cmd.exe  [2024-01-01T13:00:10.000]
        cmd: cmd.exe /c whoami
        2200  C:\Windows\System32\whoami.exe  [2024-01-01T13:00:11.000]
    [inject: -] 3000  C:\Windows\System32\notepad.exe  [2024-01-01T13:00:20.000]
    [file-run: C:\Users\Public\stage2.exe] 5000  C:\Users\Public\stage2.exe  [2024-01-01T13:01:00.000]
```

It is a single file, `process_tree.py`, and uses only the Python standard
library (Python 3.10 or newer). Nothing to install.

## Quick start

```bash
git clone <this repo>
cd sysmon-process-tree
python process_tree.py examples/sample_events.xml --match evil.exe
```

On your own data:

```bash
python process_tree.py all_events.xml --match "suspicious_update.exe"
```

This writes two files in the current folder:

* `process_tree_suspicious_update.csv` - every event of every process in the tree, sorted by time
* `process_tree_suspicious_update_nodes.csv` - one row per process, in tree order

## Input format

XML of Windows events, in the standard Windows event schema:

```xml
<Events>
  <Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
    <System>
      <Provider Name="Microsoft-Windows-Sysmon" ... />
      <EventID>1</EventID>
      <TimeCreated SystemTime="2023-06-20T07:33:22.4401622Z" />
      <EventRecordID>13042411</EventRecordID>
      <Execution ProcessID="4304" ThreadID="7044" />
      <Channel>Microsoft-Windows-Sysmon/Operational</Channel>
      <Computer>HOST-1</Computer>
      <Security UserID="S-1-5-18" />
    </System>
    <EventData>
      <Data Name="ProcessId">34796</Data>
      <Data Name="Image">C:\Users\user\Desktop\tool.exe</Data>
      ...
    </EventData>
  </Event>
  ...
</Events>
```

Also accepted:

* `<Event>` elements one after another with no `<Events>` root (the raw output of `wevtutil`)
* UTF-8 or UTF-16 files, with or without an `<?xml ...?>` line
* several files, a folder (all `*.xml` in it) or a wildcard (`logs/*.xml`).
  An event that appears in more than one file (same Computer, Channel and
  EventRecordID) is kept once.
* files of any size. A 600 MB file with 350,000 events takes about 2 minutes
  and about 750 MB of memory.

### Getting the XML

From a live machine (run as administrator):

```powershell
wevtutil qe Microsoft-Windows-Sysmon/Operational /f:xml /e:Events > sysmon.xml
```

From a saved `.evtx` file:

```powershell
wevtutil qe C:\path\to\Sysmon.evtx /lf:true /f:xml /e:Events > sysmon.xml
```

`/e:Events` adds the `<Events>` root. The tool works without it too.

## Options

| Option | What it does |
|---|---|
| `XML ...` | Input file(s) or folder(s). Required. |
| `-m`, `--match TEXT` | Required. Text to look for in any field of an event (substring, case-insensitive). Every process that has such an event is a starting point. |
| `--match-fields F1,F2` | Search for `--match` only in these fields. For example `--match-fields Image` starts only from processes that *are* the file, not ones that touched it (Explorer, the browser that downloaded it, ...). `--match 4242 --match-fields ProcessId` starts from one PID. |
| `--by-guid` | Link processes by `ProcessGuid` instead of `ProcessId` (see "PID reuse" below). |
| `--links L1,L2` | Which link types to follow (see the table below). Default: all. `--links spawn` gives the classic parent/child tree. |
| `--tz-offset H` | Hours to add to UTC for the `TimeCreatedLocal` column and the screen output. Default `3` (Israel summer time). Use `0` to keep UTC. |
| `-o`, `--output FILE` | Output CSV name. Default `process_tree_<match>.csv`. The nodes file is named `<output>_nodes.csv`. |

Run `python process_tree.py --help` for the full description.

## How it works

1. Every event that contains the `--match` text marks its process as a **starting point**.
2. From every process in the tree, follow links to new processes:

| Link | Sysmon events | Meaning |
|---|---|---|
| `spawn` | 1 | It started the process (`ParentProcessId` / `ParentProcessGuid`). |
| `inject` | 8 | It created a remote thread in the process. |
| `access` | 10 | It opened the process with write or create-thread rights (`GrantedAccess` has `0x20` or `0x2`). Read-only access is ignored. |
| `pipe` | 17 then 18 | It created a named pipe and another process connected to it later. |
| `file` | 11 then 1 / 7 | It wrote a file, and later another process was started from that file (`file-run`), loaded it as a DLL (`file-load`), or got it as an argument (`file-arg`: `powershell -f x.ps1`, `cmd /c x.bat`, ...). |
| `registry` | 13 then 1 | It wrote a program path into the registry (Run key, service ImagePath, ...) and later a process was started from that path. |
| `handoff` | 1 / 13 / 20 then 1 | It handed a command to another launcher and that command ran later with a different parent: `schtasks /create /tr ...`, `sc create binPath= ...`, `wmic process call create ...`, a registry value it wrote, or a WMI consumer that names a file it wrote. |
| `net` | 3 and 3 | A network connection whose two ends are both on this host (same protocol, IPs and ports, within 10 seconds). |
| `service` | 17 / 11 then 13 by `services.exe` | A service was created whose ImagePath names a pipe the process created within 60 seconds (Meterpreter `getsystem`: `cmd.exe /c echo x > \\.\pipe\x`) or a file it wrote. The service becomes its own node `service:<name>` with its registry events, and the process the service ran is added under it as `service-run`. |

3. Repeat until no new processes are found.
4. Write every event of every process in the tree.

If a process was first reached by an indirect link but its real parent
(event 1) is also in the tree, it is moved under its real parent.

### Time

Every process joins the tree at a point in time: a starting point at its first
matching event, any other process at the time of its link. For a process that
was pulled in by `inject`, `access`, `pipe`, `file`, `registry` and so on,
only events **from that time on** are kept. For an injected `explorer.exe` you
get what it did after the injection, not its whole day.

### PID reuse

Windows reuses PIDs. In the default PID mode, a link is accepted only if it
happened after its source process joined the tree. This removes earlier owners
of a PID but not later ones. `--by-guid` uses Sysmon's `ProcessGuid`, which is
unique per process, and does not have this problem.

### What it cannot see

Sysmon does not log these, so they are not followed: COM/DCOM, RPC/ALPC,
shared memory, window messages, reading files or registry values that the tree
wrote, and WMI method calls. A WMI consumer (events 19-21 have no process ID)
is linked only when it names a file the tree wrote.

## Output

### `process_tree_<match>.csv`

One row per event, sorted by time. The columns are:

| Column | Meaning |
|---|---|
| `TreeRoot` | Name of the tree: the root's file name. `Root<n>` if unknown, `name#2`, `name#3` when two roots have the same name. |
| `TreePath` | The chain from the root to this process, e.g. `evil.exe[2000] -> cmd.exe[2100] ~> inject:explorer.exe[3000]` |
| `TreeDepth` | 0 for a root, 1 for its children, ... |
| `TreeParent` | The parent process in the tree (PID, or GUID with `--by-guid`) |
| `TreeLink` | How the process joined the tree: `match`, `spawn`, `inject`, `access`, `pipe`, `file-run`, `file-load`, `file-arg`, `registry`, `handoff`, `net`, `service`, `service-run` |
| `TreeLinkDetail` | Details of the link: pipe name, file path, access mask, command, ... |
| `Computer`, `Channel`, `EventRecordID`, `EventID` | From the event's `<System>` |
| `TimeCreatedUTC`, `TimeCreatedLocal` | Event time, UTC and UTC + `--tz-offset` |
| `Provider`, `Level`, `Task`, `Opcode`, `Keywords` | From `<System>` |
| `ExecProcessID`, `ExecThreadID`, `UserSID` | From `<System>` (the Sysmon service's own PID, not the logged process) |
| `Source` | The input file the event came from |
| everything else | Every `<Data Name="...">` field of the events, in alphabetical order (`CommandLine`, `Image`, `ParentProcessId`, `TargetFilename`, ...) |

Arrows in `TreePath`:

| Arrow | Meaning |
|---|---|
| `->` | created (spawned) by the previous process |
| `~>` | injected into or taken over by it (events 8, 10) |
| `=>` | started indirectly by it (pipe, file, registry, handoff, service) |
| `<>` | talked to it over a local network connection |

The file is UTF-8 with a BOM, so Excel opens it with the right characters.

### `process_tree_<match>_nodes.csv`

One row per process, in tree order: `TreeRoot`, `TreePath`, `TreeDepth`,
`TreeLink`, `TreeLinkDetail`, `ProcessId`, `ProcessGuid`, `Image`,
`CommandLine`, `JoinedLocal` (when it joined the tree), `Records` (number of
events) and `EventIDs` (count per event ID, e.g. `1x1 3x40 11x2`).

## Examples

```bash
# everything that came from a file, starting only from the file's own process
python process_tree.py sysmon.xml --match update.exe --match-fields Image

# only the classic parent/child tree, linked by ProcessGuid
python process_tree.py sysmon.xml --match update.exe --links spawn --by-guid

# start from one PID, keep times in UTC
python process_tree.py sysmon.xml --match 4242 --match-fields ProcessId --tz-offset 0

# several machines' logs in one folder
python process_tree.py logs/ --match update.exe -o update_tree.csv
```

## Install as a command (optional)

```bash
pip install .
process-tree sysmon.xml --match evil.exe
```

## Tests

```bash
python -m unittest -v
```

The tests use `examples/sample_events.xml`, a small made-up log. No real data
is included in this repository.

## License

MIT - see [LICENSE](LICENSE).
