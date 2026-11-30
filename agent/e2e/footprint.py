"""Footprint and speed of the Windows agent (ТЗ 2.1, section 10; acceptance test 16). A repeatable measurement, not
a pytest test: it prints a summary against the targets of the TZ and writes every number to a JSON file.

    .venv\\Scripts\\python.exe agent\\e2e\\footprint.py --server <dlp-server.exe> [--dist agent\\dist] [--work <folder>]
        [--port 8161] [--phases startup,idle,idle-default-poll,burst-folder,burst-medium,burst-documents,module,gate,
        medium-decision,copy,final-idle,offline,burst-medium-sustained] [--idle-seconds 120] [--offline-files 6000]
        [--out footprint.json]

It starts a throwaway dlp-server (a new SQLite database in the work folder, its own keys and a random administrator
password, loopback only) and the real agent of the package as a plain process, the way agent\\e2e\\conftest.py does,
with its data, a watched folder and a folder standing in for a flash drive (DLP_LAB_REMOVABLE_ROOTS) in the work
folder. Unlike conftest.py it builds nothing: the server program is given (a build of a known commit), so a
half-edited working tree is never what is measured. Nothing of the computer is changed (no service, no registry,
no real medium); the IIN in the files is the made-up one of the tests.

The agent and everything it starts (dlp-inspect.exe, Tesseract, its own OCR helper) run inside a job object of this
script: the accounting of the job counts the processor time of all of them, also of the short-lived ones, and the
memory of the agent process is read from Windows (working set, private bytes). Processor shares are given per
logical CPU and per machine (divided by the logical CPUs of this computer): the TZ means the share of the machine.

Targets of the TZ (section 10): a decision to block within 1 s for a file up to 10 MB of a supported format; on
average at most 3 % of the processor in the background and at most 15 % over one minute while a file is checked;
at most 200 MB of memory; copying at most 10 % slower; at least 7 days of work without the server (the design flow
is up to 2 000 events per workstation per day, section 8.2).
"""

from __future__ import annotations

import argparse
import ctypes
import io
import json
import os
import random
import secrets
import shutil
import socket
import sqlite3
import statistics
import subprocess
import sys
import threading
import time
import zipfile
import zlib
from ctypes import wintypes as wt
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote
from xml.sax.saxutils import escape

import httpx

ROOT = Path(__file__).resolve().parents[2]
SAMPLES = ROOT / "server" / "internal" / "inspect" / "testdata"
IIN = "900515300018"  # made up: the IIN of the tests
DEPARTMENT = "Бухгалтерия"
EXTENSION = {"Origin": "chrome-extension://footprint"}
CPUS = os.cpu_count() or 1
MB = 1024 * 1024
ALL_PHASES = ["startup", "idle", "idle-default-poll", "burst-folder", "burst-medium", "burst-documents", "module", "gate", "medium-decision",
              "copy", "final-idle", "offline"]
# Not in the default run (about two minutes more): 1000 files onto the medium, read for longer than a minute.
EXTRA_PHASES = ["burst-medium-sustained"]
TARGETS = {"decision_seconds": 1.0, "background_cpu_percent": 3.0, "busy_cpu_percent_1min": 15.0, "memory_mb": 200.0,
           "copy_slowdown_percent": 10.0, "offline_days": 7, "events_per_day": 2000}

# ---------------------------------------------------------------------------------------------------- Windows ----

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
ntdll = ctypes.WinDLL("ntdll")

PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_READ = 0x0010
CREATE_SUSPENDED = 0x00000004
CREATE_NEW_PROCESS_GROUP = 0x00000200
CREATE_NO_WINDOW = 0x08000000
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
JOB_BASIC_PROCESS_ID_LIST = 3
JOB_BASIC_AND_IO_ACCOUNTING = 8
JOB_EXTENDED_LIMIT = 9
TH32CS_SNAPPROCESS = 0x2
INVALID_HANDLE = ctypes.c_void_p(-1).value


class FILETIME(ctypes.Structure):
    _fields_ = [("low", wt.DWORD), ("high", wt.DWORD)]

    def ticks(self):
        return (self.high << 32) | self.low


class MEMORY_COUNTERS(ctypes.Structure):
    _fields_ = [("cb", wt.DWORD), ("PageFaultCount", wt.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t), ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t), ("PrivateUsage", ctypes.c_size_t)]


class IO_COUNTERS(ctypes.Structure):
    _fields_ = [(name, ctypes.c_uint64) for name in ("ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
                                                      "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]


class JOB_ACCOUNTING(ctypes.Structure):
    _fields_ = [("TotalUserTime", ctypes.c_int64), ("TotalKernelTime", ctypes.c_int64), ("ThisPeriodTotalUserTime", ctypes.c_int64),
                ("ThisPeriodTotalKernelTime", ctypes.c_int64), ("TotalPageFaultCount", wt.DWORD), ("TotalProcesses", wt.DWORD),
                ("ActiveProcesses", wt.DWORD), ("TotalTerminatedProcesses", wt.DWORD)]


class JOB_ACCOUNTING_AND_IO(ctypes.Structure):
    _fields_ = [("basic", JOB_ACCOUNTING), ("io", IO_COUNTERS)]


class JOB_BASIC_LIMITS(ctypes.Structure):
    _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64), ("PerJobUserTimeLimit", ctypes.c_int64), ("LimitFlags", wt.DWORD),
                ("MinimumWorkingSetSize", ctypes.c_size_t), ("MaximumWorkingSetSize", ctypes.c_size_t), ("ActiveProcessLimit", wt.DWORD),
                ("Affinity", ctypes.c_size_t), ("PriorityClass", wt.DWORD), ("SchedulingClass", wt.DWORD)]


class JOB_EXTENDED_LIMITS(ctypes.Structure):
    _fields_ = [("BasicLimitInformation", JOB_BASIC_LIMITS), ("IoInfo", IO_COUNTERS), ("ProcessMemoryLimit", ctypes.c_size_t),
                ("JobMemoryLimit", ctypes.c_size_t), ("PeakProcessMemoryUsed", ctypes.c_size_t), ("PeakJobMemoryUsed", ctypes.c_size_t)]


class JOB_PROCESS_IDS(ctypes.Structure):
    _fields_ = [("assigned", wt.DWORD), ("listed", wt.DWORD), ("ids", ctypes.c_size_t * 512)]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [("dwSize", wt.DWORD), ("cntUsage", wt.DWORD), ("th32ProcessID", wt.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                ("th32ModuleID", wt.DWORD), ("cntThreads", wt.DWORD), ("th32ParentProcessID", wt.DWORD), ("pcPriClassBase", ctypes.c_long),
                ("dwFlags", wt.DWORD), ("szExeFile", ctypes.c_wchar * 260)]


def _prototypes():
    k = kernel32
    k.CreateJobObjectW.restype, k.CreateJobObjectW.argtypes = wt.HANDLE, [ctypes.c_void_p, wt.LPCWSTR]
    k.AssignProcessToJobObject.restype, k.AssignProcessToJobObject.argtypes = wt.BOOL, [wt.HANDLE, wt.HANDLE]
    k.SetInformationJobObject.restype, k.SetInformationJobObject.argtypes = wt.BOOL, [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD]
    k.QueryInformationJobObject.restype = wt.BOOL
    k.QueryInformationJobObject.argtypes = [wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)]
    k.TerminateJobObject.restype, k.TerminateJobObject.argtypes = wt.BOOL, [wt.HANDLE, wt.UINT]
    k.GetProcessTimes.restype = wt.BOOL
    k.GetProcessTimes.argtypes = [wt.HANDLE] + [ctypes.POINTER(FILETIME)] * 4
    k.K32GetProcessMemoryInfo.restype, k.K32GetProcessMemoryInfo.argtypes = wt.BOOL, [wt.HANDLE, ctypes.c_void_p, wt.DWORD]
    k.GetProcessHandleCount.restype, k.GetProcessHandleCount.argtypes = wt.BOOL, [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
    k.OpenProcess.restype, k.OpenProcess.argtypes = wt.HANDLE, [wt.DWORD, wt.BOOL, wt.DWORD]
    k.CloseHandle.restype, k.CloseHandle.argtypes = wt.BOOL, [wt.HANDLE]
    k.CreateToolhelp32Snapshot.restype, k.CreateToolhelp32Snapshot.argtypes = wt.HANDLE, [wt.DWORD, wt.DWORD]
    k.Process32FirstW.restype, k.Process32FirstW.argtypes = wt.BOOL, [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k.Process32NextW.restype, k.Process32NextW.argtypes = wt.BOOL, [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
    k.GetSystemTimes.restype, k.GetSystemTimes.argtypes = wt.BOOL, [ctypes.POINTER(FILETIME)] * 3
    ntdll.NtResumeProcess.restype, ntdll.NtResumeProcess.argtypes = ctypes.c_long, [wt.HANDLE]


_prototypes()


def _check(ok, what):
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error(), what)


def process_cpu(handle):
    """Processor time of a process (user + kernel), in seconds."""
    created, ended, kernel, user = FILETIME(), FILETIME(), FILETIME(), FILETIME()
    if not kernel32.GetProcessTimes(handle, ctypes.byref(created), ctypes.byref(ended), ctypes.byref(kernel), ctypes.byref(user)):
        return None
    return (kernel.ticks() + user.ticks()) / 1e7


def process_memory(handle):
    counters = MEMORY_COUNTERS()
    counters.cb = ctypes.sizeof(counters)
    if not kernel32.K32GetProcessMemoryInfo(handle, ctypes.byref(counters), counters.cb):
        return None
    return {"ws": counters.WorkingSetSize, "peak_ws": counters.PeakWorkingSetSize, "private": counters.PrivateUsage,
            "peak_private": counters.PeakPagefileUsage}


def handle_count(handle):
    count = wt.DWORD()
    return count.value if kernel32.GetProcessHandleCount(handle, ctypes.byref(count)) else None


def processes():
    """pid -> (parent pid, threads, program name) of every process of the computer."""
    found = {}
    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if not snapshot or snapshot == INVALID_HANDLE:
        return found
    try:
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(entry)
        more = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while more:
            found[entry.th32ProcessID] = (entry.th32ParentProcessID, entry.cntThreads, entry.szExeFile)
            more = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return found


def system_busy():
    """(busy, total) processor seconds of the whole computer since it started, summed over the logical CPUs."""
    idle, kernel, user = FILETIME(), FILETIME(), FILETIME()
    kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user))
    total = (kernel.ticks() + user.ticks()) / 1e7  # the kernel time includes the idle time
    return total - idle.ticks() / 1e7, total


class Job:
    """A job object of this script: the processes started in it and everything they start are counted together and
    ended together (also when this script dies)."""

    def __init__(self):
        self.handle = kernel32.CreateJobObjectW(None, None)
        _check(self.handle, "CreateJobObject")
        limits = JOB_EXTENDED_LIMITS()
        limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        _check(kernel32.SetInformationJobObject(self.handle, JOB_EXTENDED_LIMIT, ctypes.byref(limits), ctypes.sizeof(limits)), "SetInformationJobObject")

    def start(self, command, **options):
        """Starts a program suspended, puts it into the job, then lets it run: not one instruction runs outside."""
        flags = options.pop("creationflags", 0) | CREATE_SUSPENDED | CREATE_NO_WINDOW
        process = subprocess.Popen(command, creationflags=flags, **options)
        handle = int(process._handle)
        try:
            _check(kernel32.AssignProcessToJobObject(self.handle, handle), "AssignProcessToJobObject")
            if ntdll.NtResumeProcess(handle) != 0:
                raise OSError("the process could not be resumed")
        except BaseException:
            process.kill()
            raise
        return process

    def accounting(self):
        info = JOB_ACCOUNTING_AND_IO()
        _check(kernel32.QueryInformationJobObject(self.handle, JOB_BASIC_AND_IO_ACCOUNTING, ctypes.byref(info), ctypes.sizeof(info), None), "accounting")
        b = info.basic
        return {"cpu": (b.TotalUserTime + b.TotalKernelTime) / 1e7, "processes": b.TotalProcesses, "active": b.ActiveProcesses,
                "read_bytes": info.io.ReadTransferCount, "write_bytes": info.io.WriteTransferCount}

    def peaks(self):
        limits = JOB_EXTENDED_LIMITS()
        _check(kernel32.QueryInformationJobObject(self.handle, JOB_EXTENDED_LIMIT, ctypes.byref(limits), ctypes.sizeof(limits), None), "limits")
        return {"peak_process_commit": limits.PeakProcessMemoryUsed, "peak_job_commit": limits.PeakJobMemoryUsed}

    def pids(self):
        ids = JOB_PROCESS_IDS()
        if not kernel32.QueryInformationJobObject(self.handle, JOB_BASIC_PROCESS_ID_LIST, ctypes.byref(ids), ctypes.sizeof(ids), None):
            return []
        return [ids.ids[i] for i in range(ids.listed)]

    def close(self):
        if self.handle:
            kernel32.TerminateJobObject(self.handle, 1)
            kernel32.CloseHandle(self.handle)
            self.handle = None


def family_memory(pids):
    """Working set and private bytes of the processes, summed (the agent and the readers it started)."""
    ws = private = 0
    for pid in pids:
        handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_VM_READ, False, pid)
        if not handle:
            continue
        try:
            memory = process_memory(handle)
            if memory:
                ws += memory["ws"]
                private += memory["private"]
        finally:
            kernel32.CloseHandle(handle)
    return ws, private


class Others:
    """The processor time of system processes that work for a caller (WMI providers, the WMI and event log services):
    the agent asks WMI for devices and reads event journals, and that time is not in the job. Rough: processes that end
    between two samples lose their last share."""

    NAMES = {"wmiprvse.exe"}

    def __init__(self):
        self.service_pids = set()
        for service in ("winmgmt", "eventlog"):
            try:
                text = subprocess.run(["sc", "queryex", service], capture_output=True, text=True, timeout=10).stdout
                for line in text.splitlines():
                    key, _, value = line.partition(":")
                    if key.strip().upper() in ("PID", "ИД_ПРОЦЕССА") and value.strip().isdigit():
                        self.service_pids.add(int(value.strip()))
            except (OSError, ValueError, subprocess.SubprocessError):
                pass
        self.last = {}
        self.total = 0.0
        self.opened = False

    def sample(self):
        """The processor seconds counted so far; None while not one of those processes could be opened (they belong
        to the system: a run without elevation cannot read them)."""
        seen = {}
        for pid, (_, _, name) in processes().items():
            if name.lower() not in self.NAMES and pid not in self.service_pids:
                continue
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
            if not handle:
                continue
            try:
                cpu = process_cpu(handle)
            finally:
                kernel32.CloseHandle(handle)
            if cpu is not None:
                self.opened = True
                seen[pid] = cpu
                if pid in self.last:
                    self.total += max(0.0, cpu - self.last[pid])
        self.last = seen
        return self.total if self.opened else None


class Sampler(threading.Thread):
    """Samples the agent process and its job every `interval` seconds until stopped."""

    def __init__(self, process, job, interval=1.0):
        super().__init__(daemon=True)
        self.handle = int(process._handle)
        self.pid = process.pid
        self.job = job
        self.interval = interval
        self.samples = []
        self.others = Others()
        self.halt = threading.Event()
        self.lock = threading.Lock()

    def sample(self):
        now = time.monotonic()
        cpu = process_cpu(self.handle)
        memory = process_memory(self.handle) or {}
        account = self.job.accounting()
        pids = self.job.pids()
        family_ws, family_private = family_memory(pids)
        busy, total = system_busy()
        everyone = processes()
        threads = everyone.get(self.pid, (0, 0, ""))[1]
        # The readers the agent started (dlp-inspect.exe, Tesseract, its OCR helper): neither the agent itself nor
        # the console host Windows gives every console program.
        readers = sum(1 for pid in pids if pid != self.pid and everyone.get(pid, (0, 0, ""))[2].lower() != "conhost.exe")
        row = {"t": now, "agent_cpu": cpu, "job_cpu": account["cpu"], "ws": memory.get("ws"), "private": memory.get("private"),
               "peak_ws": memory.get("peak_ws"), "handles": handle_count(self.handle), "threads": threads, "family_ws": family_ws,
               "family_private": family_private, "active": account["active"], "readers": readers, "processes": account["processes"],
               "read_bytes": account["read_bytes"], "write_bytes": account["write_bytes"], "sys_busy": busy, "sys_total": total,
               "others_cpu": self.others.sample()}
        with self.lock:
            self.samples.append(row)
        return row

    def run(self):
        next_tick = time.monotonic()
        while not self.halt.is_set():
            try:
                self.sample()
            except OSError:
                pass  # the process has ended
            next_tick += self.interval
            self.halt.wait(max(0.0, next_tick - time.monotonic()))

    def stop(self):
        self.halt.set()
        self.join(5)

    def window(self, start, end=None):
        end = time.monotonic() if end is None else end
        with self.lock:
            return [row for row in self.samples if start <= row["t"] <= end]


def slope(points):
    """Least-squares slope of (x, y) points."""
    if len(points) < 3:
        return 0.0
    mean_x = sum(x for x, _ in points) / len(points)
    mean_y = sum(y for _, y in points) / len(points)
    spread = sum((x - mean_x) ** 2 for x, _ in points)
    return sum((x - mean_x) * (y - mean_y) for x, y in points) / spread if spread else 0.0


def summarize(rows):
    """Processor and memory over a window of samples."""
    rows = [row for row in rows if row["agent_cpu"] is not None and row["ws"] is not None]
    if len(rows) < 2:
        return {"samples": len(rows)}
    first, last = rows[0], rows[-1]
    seconds = last["t"] - first["t"]
    job_cpu = last["job_cpu"] - first["job_cpu"]
    agent_cpu = last["agent_cpu"] - first["agent_cpu"]
    peaks = [(b["job_cpu"] - a["job_cpu"]) / (b["t"] - a["t"]) * 100 for a, b in zip(rows, rows[1:]) if b["t"] > a["t"]]
    minute, j = None, 0
    for i, row in enumerate(rows):  # the busiest minute (sliding window of at least 60 s)
        while j < len(rows) and rows[j]["t"] - row["t"] < 60:
            j += 1
        if j >= len(rows):
            break
        share = (rows[j]["job_cpu"] - row["job_cpu"]) / (rows[j]["t"] - row["t"]) * 100
        minute = share if minute is None else max(minute, share)
    others = None if first["others_cpu"] is None or last["others_cpu"] is None else last["others_cpu"] - first["others_cpu"]
    sys_share = (last["sys_busy"] - first["sys_busy"]) / max(1e-9, last["sys_total"] - first["sys_total"]) * 100
    return {
        "samples": len(rows), "seconds": round(seconds, 1),
        "agent_cpu_seconds": round(agent_cpu, 3), "job_cpu_seconds": round(job_cpu, 3),
        "cpu_percent_of_one_cpu": round(job_cpu / seconds * 100, 3), "cpu_percent_of_machine": round(job_cpu / seconds * 100 / CPUS, 3),
        "agent_process_cpu_percent_of_one_cpu": round(agent_cpu / seconds * 100, 3),
        "peak_1s_cpu_percent_of_one_cpu": round(max(peaks), 1), "peak_1s_cpu_percent_of_machine": round(max(peaks) / CPUS, 2),
        "busiest_minute_cpu_percent_of_one_cpu": None if minute is None else round(minute, 2),
        "busiest_minute_cpu_percent_of_machine": None if minute is None else round(minute / CPUS, 3),
        "ws_mb": {"first": round(first["ws"] / MB, 1), "last": round(last["ws"] / MB, 1), "max": round(max(r["ws"] for r in rows) / MB, 1),
                  "mean": round(statistics.mean(r["ws"] for r in rows) / MB, 1)},
        "private_mb": {"first": round(first["private"] / MB, 1), "last": round(last["private"] / MB, 1),
                       "max": round(max(r["private"] for r in rows) / MB, 1)},
        "family_ws_max_mb": round(max(r["family_ws"] for r in rows) / MB, 1),
        "family_private_max_mb": round(max(r["family_private"] for r in rows) / MB, 1),
        "private_slope_mb_per_min": round(slope([(r["t"] / 60, r["private"] / MB) for r in rows]), 3),
        "ws_slope_mb_per_min": round(slope([(r["t"] / 60, r["ws"] / MB) for r in rows]), 3),
        "handles": {"first": first["handles"], "last": last["handles"], "max": max(r["handles"] or 0 for r in rows)},
        "threads": {"first": first["threads"], "last": last["threads"], "max": max(r["threads"] for r in rows)},
        "processes_started": last["processes"] - first["processes"],
        "io_read_mb": round((last["read_bytes"] - first["read_bytes"]) / MB, 1),
        "io_write_mb": round((last["write_bytes"] - first["write_bytes"]) / MB, 1),
        "wmi_and_eventlog_cpu_seconds": None if others is None else round(others, 3),
        "computer_busy_percent": round(sys_share, 1),
        "readers_max": max(r["readers"] for r in rows),
        # One row a sample: seconds from the start, processor of the job in % of one CPU since the previous row,
        # working set and private bytes of the agent in MB, its handles, the readers alive in the job.
        "series": [[round(b["t"] - first["t"], 1), round((b["job_cpu"] - a["job_cpu"]) / max(1e-9, b["t"] - a["t"]) * 100, 1),
                    round(b["ws"] / MB, 1), round(b["private"] / MB, 1), b["handles"], b["readers"]] for a, b in zip(rows, rows[1:])],
    }


# ------------------------------------------------------------------------------------------- server and console ----


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def clean_environment():
    return {name: value for name, value in os.environ.items() if not name.startswith("DLP_") and name not in ("DATABASE_URL", "REQUIRE_MFA")}


class Server:
    """A throwaway dlp-server: its own database, keys and administrator password, on the loopback address."""

    def __init__(self, binary, work, port):
        self.binary, self.work, self.port = str(binary), Path(work), port
        self.database = self.work / "server.db"
        self.password = "Footprint-" + secrets.token_urlsafe(24) + "-7a!"
        self.url = f"http://127.0.0.1:{port}"
        self.environment = clean_environment() | {
            "DATABASE_URL": "sqlite:///" + self.database.as_posix(), "DLP_ADMIN_PASSWORD": self.password,
            "DLP_KEY_FILE": str(self.work / "mfa.key"), "DLP_AUDIT_KEY_FILE": str(self.work / "audit.key"),
            "DLP_EVIDENCE_KEY_FILE": str(self.work / "evidence.key"), "DLP_LISTEN": f"127.0.0.1:{port}", "DLP_MFA": "off",
            "REQUIRE_MFA": "false", "DLP_DEFAULT_POLICIES": "off", "DLP_MONITOR_ENABLED": "false"}
        self.job = None
        self.process = None

    def start(self):
        self.work.mkdir(parents=True, exist_ok=True)
        migrated = subprocess.run([self.binary, "migrate"], cwd=self.work, env=self.environment, capture_output=True, timeout=300)
        if migrated.returncode != 0:
            raise RuntimeError("migrate failed: " + migrated.stderr.decode(errors="replace")[-2000:])
        self.job = Job()
        self.log = open(self.work / "server.log", "ab")
        self.process = self.job.start([self.binary], cwd=self.work, env=self.environment, stdout=self.log, stderr=subprocess.STDOUT)
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                break
            try:
                if httpx.get(self.url + "/api/v1/health", timeout=2).status_code == 200:
                    return self
            except httpx.HTTPError:
                time.sleep(0.1)
        raise RuntimeError("dlp-server did not start: " + (self.work / "server.log").read_text(errors="replace")[-3000:])

    def cpu(self):
        return process_cpu(int(self.process._handle)) if self.process else None

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(15)
            except subprocess.TimeoutExpired:
                self.process.kill()
        if self.job:
            self.job.close()
        if getattr(self, "log", None):
            self.log.close()

    def events(self, sql_filter="", args=()):
        """Rows of the events the server keeps, read from its database file (read-only)."""
        connection = sqlite3.connect(self.database.as_uri() + "?mode=ro", uri=True, timeout=30)
        try:
            return connection.execute("SELECT event_type, occurred_at, received_at, details FROM dlp_events " + sql_filter, args).fetchall()
        finally:
            connection.close()

    def count(self, endpoint_id, event_type=None, path_like=None):
        where, args = "WHERE endpoint_id=?", [endpoint_id]
        if event_type:
            where, args = where + " AND event_type=?", args + [event_type]
        if path_like:
            where, args = where + " AND json_extract(details,'$.path') LIKE ?", args + [path_like]
        connection = sqlite3.connect(self.database.as_uri() + "?mode=ro", uri=True, timeout=30)
        try:
            return connection.execute("SELECT COUNT(*) FROM dlp_events " + where, args).fetchone()[0]
        finally:
            connection.close()


class Console:
    """The console of the officer: one signed-in session of the administrator."""

    def __init__(self, server):
        self.http = httpx.Client(base_url=server.url, timeout=120)
        reply = self.http.post("/api/v1/auth/login", json={"username": "admin", "password": server.password})
        if reply.status_code != 200:
            raise RuntimeError(f"login failed: {reply.status_code} {reply.text[:300]}")
        # The bursts of this measurement write hundreds of files to the medium on purpose: the rule of mass export, on by
        # default, would take them off it and close the medium. It is switched off for the measurement.
        rule = self.http.get("/api/v1/settings/bulk-export")
        if rule.status_code == 200:
            self.http.put("/api/v1/settings/bulk-export", json=rule.json() | {"enabled": False}).raise_for_status()

    def token(self, department=DEPARTMENT):
        reply = self.http.post("/api/v1/enrollment-tokens", json={"department": department})
        reply.raise_for_status()
        return reply.json()["token"]

    def policy(self, **fields):
        body = {"name": "Footprint " + os.urandom(3).hex(), "channel": "file", "condition": "classifier", "value": "kz_iin", "mode": "alert",
                "department": DEPARTMENT, "inspect_content": True} | fields
        reply = self.http.post("/api/v1/policies", json=body)
        if reply.status_code != 201:
            raise RuntimeError(f"policy refused: {reply.status_code} {reply.text[:500]}")
        policy = reply.json()
        if body["mode"] == "block" or body.get("severity") == "critical":
            reviewed = self.http.post(f"/api/v1/policies/{policy['id']}/review", json={"version": policy["version"], "comment": "Замер нагрузки агента"})
            if reviewed.status_code not in (200, 201):
                raise RuntimeError(f"review refused: {reviewed.status_code} {reviewed.text[:300]}")
        active = self.http.post(f"/api/v1/policies/{policy['id']}/status", json={"status": "active"})
        if active.status_code != 200:
            raise RuntimeError(f"activation refused: {active.status_code} {active.text[:300]}")
        return policy

    def retire(self, policy):
        self.http.post(f"/api/v1/policies/{policy['id']}/status", json={"status": "archived"})

    def endpoint(self, hostname_or_id):
        for endpoint in self.http.get("/api/v1/endpoints").json():
            if hostname_or_id in (endpoint["id"], endpoint["hostname"]):
                return endpoint
        return None


def wait_for(probe, timeout=60, pause=0.25, what="the expected state"):
    deadline = time.monotonic() + timeout
    while True:
        found = probe()
        if found:
            return found
        if time.monotonic() > deadline:
            raise TimeoutError(f"timed out after {timeout}s waiting for {what}")
        time.sleep(pause)


# ------------------------------------------------------------------------------------------------------- agent ----


class Agent:
    """The agent of the package as a plain process, in a job of this script, with its folders in the work folder."""

    def __init__(self, dist, base, server_url):
        self.program = Path(dist) / "dlp-agent.exe"
        self.inspect_program = Path(dist) / "dlp-inspect.exe"
        self.base = Path(base)
        self.data, self.documents, self.stick = self.base / "data", self.base / "documents", self.base / "stick"
        for folder in (self.data, self.documents, self.stick):
            folder.mkdir(parents=True, exist_ok=True)
        self.serial = "FOOT-" + os.urandom(4).hex().upper()
        self.hostname = "FOOTPRINT-" + os.urandom(3).hex().upper()
        self.gate_port = free_port()
        self.server_url = server_url
        self.process = self.job = self.sampler = self.log = None
        self.endpoint_id = None
        self.started_at = None

    def environment(self, server_url, token=None, extra=None):
        settings = {
            "DLP_SERVER_URL": server_url, "DLP_AGENT_DATA": str(self.data), "DLP_POLL_SECONDS": "5",
            "DLP_WATCH_DIRECTORIES": str(self.documents), "DLP_LAB_REMOVABLE_ROOTS": f"{self.stick}={self.serial}",
            "DLP_MEDIA_REQUEST": "auto", "DLP_BROWSER_PORT": str(self.gate_port), "DLP_AGENT_KEY_STORAGE": "software",
            "DLP_NOTICE_LANGUAGE": "ru", "DLP_REMOVABLE_SCAN_SECONDS": "2", "DLP_CLIPBOARD_GUARD": "off", "COMPUTERNAME": self.hostname,
            # not the group policy of this computer: the agent reads the registry only for what its environment does not name
            "DLP_USB_ENFORCEMENT_ENABLED": "false", "DLP_USER_NOTICES_ENABLED": "false", "DLP_CLOUD_DISCOVERY": "off"}
        if token:
            settings["DLP_ENROLLMENT_TOKEN"] = token
        return clean_environment() | settings | (extra or {})

    def start(self, token=None, server_url=None, extra=None):
        assert not self.alive(), "the agent runs already"
        self.job = Job()
        self.log = open(self.base / "agent-output.log", "ab")
        self.started_at = time.monotonic()
        self.process = self.job.start([str(self.program)], env=self.environment(server_url or self.server_url, token, extra), stdout=self.log,
                                      stderr=subprocess.STDOUT, creationflags=CREATE_NEW_PROCESS_GROUP)
        self.sampler = Sampler(self.process, self.job)
        self.sampler.start()
        return self.started_at

    def alive(self):
        return self.process is not None and self.process.poll() is None

    def stop(self):
        if self.sampler:
            self.sampler.stop()
        if self.alive():
            self.process.terminate()
            try:
                self.process.wait(15)
            except subprocess.TimeoutExpired:
                self.process.kill()
        if self.job:
            self.job.close()
            self.job = None
        if self.log:
            self.log.close()
            self.log = None

    def hello(self):
        try:
            reply = httpx.post(f"http://127.0.0.1:{self.gate_port}/v1/hello", headers=EXTENSION, json={}, timeout=2)
            return reply.json() if reply.status_code == 200 else None
        except (httpx.HTTPError, ValueError):
            return None

    def journal(self, tail=3000):
        try:
            return (self.data / "agent.log").read_text(encoding="utf-8", errors="replace")[-tail:]
        except OSError:
            return ""


def confirmed(console, agent, policies):
    state = (console.endpoint(agent.endpoint_id) or {}).get("policy_state") or {}
    return all(state.get(p["id"], {}).get("version") == p["version"] for p in policies)


def settle(agent, quiet_seconds=8, timeout=600, average=10.0, busy=30.0, since=None):
    """Waits until the agent family has used less than `average` % of one CPU over `quiet_seconds` with no reader
    running (an idle agent uses a few % at its exchanges); returns the end of the last second with a reader or
    with more than `busy` % (after `since`)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(1)
        window = time.monotonic() - quiet_seconds - 0.5
        # The quiet seconds must come after the files were written: the agent looks at a medium every 1–2 s, and a
        # window that reaches back before the burst would take the idle seconds before it for the end of the work.
        if since is not None and window < since + 3:
            continue
        rows = agent.sampler.window(window)
        if len(rows) >= quiet_seconds and rows[-1]["t"] - rows[0]["t"] >= quiet_seconds - 1:
            share = (rows[-1]["job_cpu"] - rows[0]["job_cpu"]) / (rows[-1]["t"] - rows[0]["t"]) * 100
            if share < average and all(row["readers"] == 0 for row in rows):
                samples = agent.sampler.window(since if since is not None else 0)
                worked = [b["t"] for a, b in zip(samples, samples[1:])
                          if b["readers"] or (b["job_cpu"] - a["job_cpu"]) / max(1e-9, b["t"] - a["t"]) * 100 >= busy]
                return worked[-1] if worked else rows[0]["t"]
    raise TimeoutError("the agent did not settle")


# --------------------------------------------------------------------------------------------------- documents ----

RUSSIAN = ("студент ведомость приказ кафедра расписание семестр экзамен оценка группа деканат факультет аудитория лекция "
           "практика зачёт стипендия общежитие договор оплата справка отчёт заявление методичка диплом курсовая").split()
LATIN = ("student record order department schedule semester exam grade group dean faculty room lecture practice credit grant "
         "hostel contract payment certificate report statement manual diploma course").split()


def prose(rng, words, count):
    return " ".join(rng.choice(words) for _ in range(count))


def zipped(entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return out.getvalue()


XML = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
RELS = "http://schemas.openxmlformats.org/package/2006/relationships"
OFFICE = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"


def make_docx(paragraphs, picture=None):
    body = "".join(f'<w:p><w:r><w:t xml:space="preserve">{escape(p)}</w:t></w:r></w:p>' for p in paragraphs)
    types = (XML + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
             '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
             '<Default Extension="xml" ContentType="application/xml"/><Default Extension="jpeg" ContentType="image/jpeg"/>'
             '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>')
    rels = XML + f'<Relationships xmlns="{RELS}"><Relationship Id="rId1" Type="{OFFICE}/officeDocument" Target="word/document.xml"/></Relationships>'
    document = XML + f'<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body>{body}</w:body></w:document>'
    entries = [("[Content_Types].xml", types), ("_rels/.rels", rels), ("word/document.xml", document)]
    if picture:
        entries.append(("word/media/image1.jpeg", picture))
    return zipped(entries)


def make_xlsx(rows):
    lines = []
    for r, row in enumerate(rows, 1):
        cells = "".join(f'<c r="{chr(65 + c)}{r}" t="inlineStr"><is><t>{escape(v)}</t></is></c>' for c, v in enumerate(row))
        lines.append(f'<row r="{r}">{cells}</row>')
    main = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
    types = (XML + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
             '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
             '<Default Extension="xml" ContentType="application/xml"/>'
             '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
             '<Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>')
    rels = XML + f'<Relationships xmlns="{RELS}"><Relationship Id="rId1" Type="{OFFICE}/officeDocument" Target="xl/workbook.xml"/></Relationships>'
    workbook = XML + f'<workbook xmlns="{main}" xmlns:r="{OFFICE}"><sheets><sheet name="Лист1" sheetId="1" r:id="rId1"/></sheets></workbook>'
    book_rels = XML + f'<Relationships xmlns="{RELS}"><Relationship Id="rId1" Type="{OFFICE}/worksheet" Target="worksheets/sheet1.xml"/></Relationships>'
    sheet = XML + f'<worksheet xmlns="{main}"><sheetData>{"".join(lines)}</sheetData></worksheet>'
    return zipped([("[Content_Types].xml", types), ("_rels/.rels", rels), ("xl/workbook.xml", workbook),
                   ("xl/_rels/workbook.xml.rels", book_rels), ("xl/worksheets/sheet1.xml", sheet)])


def make_pdf(pages):
    """A PDF with one Helvetica text per page, the content of each page compressed (Latin text only)."""
    def text(line):
        return line.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    objects = {1: b"<< /Type /Catalog /Pages 2 0 R >>", 3: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"}
    kids = []
    for i, lines in enumerate(pages):
        page, content = 4 + 2 * i, 5 + 2 * i
        kids.append(f"{page} 0 R")
        stream = zlib.compress("\n".join(["BT", "/F1 9 Tf", "11 TL", "40 800 Td"] + [f"({text(line)}) Tj T*" for line in lines] + ["ET"]).encode("latin-1"))
        objects[page] = (f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> "
                         f"/Contents {content} 0 R >>").encode()
        objects[content] = b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream"
    objects[2] = f"<< /Type /Pages /Kids [{' '.join(kids)}] /Count {len(pages)} >>".encode()
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = {}
    for number in sorted(objects):
        offsets[number] = len(out)
        out += b"%d 0 obj\n" % number + objects[number] + b"\nendobj\n"
    start = len(out)
    size = max(objects) + 1
    out += b"xref\n0 %d\n0000000000 65535 f \n" % size
    for number in range(1, size):
        out += b"%010d 00000 n \n" % offsets[number]
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (size, start)
    return bytes(out)


def small_text(rng, secret):
    lines = [prose(rng, RUSSIAN, rng.randint(8, 16)) for _ in range(rng.randint(20, 50))]
    if secret:
        lines.insert(rng.randrange(len(lines)), f"Студент {rng.choice(RUSSIAN)}, ИИН {IIN}, приказ № {rng.randint(1, 999)}.")
    return "\n".join(lines).encode("utf-8")


def big_text(rng, size, secret_at=None):
    """About `size` bytes of Russian text; the IIN at the fraction `secret_at` of it (None: no IIN)."""
    block = "\n".join(prose(rng, RUSSIAN, 14) for _ in range(400)).encode("utf-8")
    data = (block * (size // len(block) + 1))[:size]
    if secret_at is not None:
        at = int(len(data) * secret_at)
        at = data.rfind(b"\n", 0, max(at, 1)) + 1
        data = data[:at] + f"ИИН {IIN}\n".encode() + data[at:]
    return data


def document_set(rng, scale=1.0, secret=True):
    """Documents of the supported formats: name -> bytes. scale 1 ≈ 100–300 KB documents."""
    words = int(30_000 * scale)
    paragraphs = [prose(rng, RUSSIAN, 60) for _ in range(max(1, words // 60))]
    rows = [[prose(rng, RUSSIAN, 2), str(rng.randint(10, 99)), prose(rng, RUSSIAN, 3), f"{rng.randint(1, 28):02}.{rng.randint(1, 12):02}.2026"]
            for _ in range(max(1, int(4_000 * scale)))]
    pages = [[prose(rng, LATIN, 12) for _ in range(60)] for _ in range(max(1, int(20 * scale)))]
    if secret:
        paragraphs.insert(len(paragraphs) // 2, f"Студент Иванов И. И., ИИН {IIN}, отчислен приказом № 17.")
        rows.insert(len(rows) // 2, ["Иванов И. И.", IIN, "отчислен", "17.11.2026"])
        pages[len(pages) // 2].insert(5, f"Student Ivanov, IIN {IIN}, order 17")
    return {"document.docx": make_docx(paragraphs), "table.xlsx": make_xlsx(rows), "scan.pdf": make_pdf(pages)}


# ------------------------------------------------------------------------------------------------------ phases ----


def brief(value):
    """The value as JSON for the console, without the series of samples."""
    def strip(item):
        if isinstance(item, dict):
            return {k: strip(v) for k, v in item.items() if k not in ("series", "timeline")}
        if isinstance(item, list):
            return [strip(v) for v in item]
        return item
    return json.dumps(strip(value), ensure_ascii=False)


def percentile(values, share):
    ordered = sorted(values)
    if not ordered:
        return None
    position = (len(ordered) - 1) * share
    low = int(position)
    high = min(low + 1, len(ordered) - 1)
    return ordered[low] + (ordered[high] - ordered[low]) * (position - low)


def timing(values):
    return {"runs": len(values), "p50": round(percentile(values, 0.5), 4), "p95": round(percentile(values, 0.95), 4),
            "max": round(max(values), 4), "min": round(min(values), 4)}


class Run:
    def __init__(self, args):
        self.args = args
        self.work = Path(args.work)
        self.rng = random.Random(20261123)
        self.results = {"started": datetime.now(timezone.utc).isoformat(), "server_binary": str(args.server), "agent_dist": str(args.dist),
                        "logical_cpus": CPUS, "targets": TARGETS, "phases": {}}
        self.server = Server(args.server, self.work / "server", args.port)
        self.console = None
        self.agent = None
        self.policies = {}

    def say(self, text):
        print(f"[{datetime.now().strftime('%H:%M:%S')}] {text}", flush=True)

    def record(self, phase, value):
        self.results["phases"][phase] = value
        self.save()

    def save(self):
        Path(self.args.out).write_text(json.dumps(self.results, ensure_ascii=False, indent=2), encoding="utf-8")

    # --- preparation ---

    def prepare(self):
        self.server.start()
        self.say(f"server {self.server.url} started")
        self.console = Console(self.server)
        self.agent = Agent(self.args.dist, self.work / "agent", self.server.url)
        self.results["agent_version"] = subprocess.run([str(self.agent.program), "--version"], capture_output=True, text=True, timeout=30).stdout.strip()
        p = self.policies
        # A rule of the file channel that needs no content: the agent reports file events and reads nothing for it.
        p["audit"] = self.console.policy(name="Footprint audit of files", mode="audit", condition="extension", value="dlpfoot", inspect_content=False)
        p["content"] = self.console.policy(name="Footprint IIN in files", mode="alert", inspect_content=True)
        p["medium"] = self.console.policy(name="Footprint IIN on media", mode="block", location="removable", severity="high")
        p["web"] = self.console.policy(name="Footprint IIN in the browser", channel="web", mode="block", severity="high")

    def enroll(self):
        agent, console = self.agent, self.console
        token = console.token()
        started = agent.start(token)
        gate = wait_for(lambda: agent.hello() and time.monotonic(), 60, 0.05, "the browser gate")
        registered = wait_for(lambda: (console.endpoint(agent.hostname) or {}).get("id") and time.monotonic(), 60, 0.2, "the registration")
        agent.endpoint_id = console.endpoint(agent.hostname)["id"]
        heartbeat = wait_for(lambda: (console.endpoint(agent.endpoint_id) or {}).get("capabilities") and time.monotonic(), 60, 0.2, "the first heartbeat")
        policies = wait_for(lambda: confirmed(console, agent, list(self.policies.values())) and time.monotonic(), 120, 0.5, "the policies")
        return {"gate_ready_s": round(gate - started, 3), "registered_s": round(registered - started, 3),
                "first_heartbeat_s": round(heartbeat - started, 3), "policies_confirmed_s": round(policies - started, 3)}

    def restart(self):
        agent, console = self.agent, self.console
        agent.stop()
        before = console.endpoint(agent.endpoint_id)["last_seen"]
        time.sleep(1)
        started = agent.start()
        gate = wait_for(lambda: agent.hello() and time.monotonic(), 60, 0.05, "the browser gate")
        seen = wait_for(lambda: console.endpoint(agent.endpoint_id)["last_seen"] != before and time.monotonic(), 60, 0.1, "a heartbeat")
        peak = agent.sampler.window(started)
        return {"gate_ready_s": round(gate - started, 3), "first_exchange_s": round(seen - started, 3),
                "ws_after_start_mb": round(max(r["ws"] or 0 for r in peak) / MB, 1) if peak else None}

    # --- phases ---

    def phase_startup(self):
        first = self.enroll()
        self.say(f"enrolled: {first}")
        restarts = [self.restart() for _ in range(3)]
        self.say(f"restarts: {restarts}")
        self.record("startup", {"first_start_with_token": first, "restarts": restarts})

    def idle(self, name, seconds):
        time.sleep(5)  # the last exchange of the previous phase is over
        start = time.monotonic()
        time.sleep(seconds)
        summary = summarize(self.agent.sampler.window(start))
        self.say(f"{name}: {brief(summary)}")
        self.record(name, summary)
        return summary

    def phase_idle_default_poll(self):
        """The same idle with the exchange of an installation (DLP_POLL_SECONDS unset: every 60 s)."""
        agent = self.agent
        agent.stop()
        agent.start(extra={"DLP_POLL_SECONDS": "60"})
        wait_for(lambda: agent.hello(), 60, 0.1, "the gate")
        time.sleep(10)
        self.idle("idle-default-poll", self.args.idle_seconds)
        agent.stop()
        agent.start()
        wait_for(lambda: agent.hello(), 60, 0.1, "the gate")

    def burst(self, name, folder, files, expected_secret, on_medium=False):
        """Writes the files, waits until the agent has settled and the server has the events, measures everything."""
        agent, server = self.agent, self.server
        folder.mkdir(parents=True, exist_ok=True)
        settle(agent, quiet_seconds=5, timeout=120)
        wall_start, start = time.time(), time.monotonic()
        for file_name, data in files.items():
            (folder / file_name).write_bytes(data)
        written = time.monotonic()
        taken_off = {}
        if on_medium:
            # How long each file with an IIN stays on the medium while the agent works through the burst.
            secret_paths = [folder / n for n in files if n.startswith("iin-")]
            deadline = time.monotonic() + 600
            while len(taken_off) < len(secret_paths) and time.monotonic() < deadline:
                for path in secret_paths:
                    if path not in taken_off and not path.exists():
                        taken_off[path] = time.monotonic() - written
                time.sleep(0.1)
        settled = settle(agent, quiet_seconds=10, timeout=900, since=start)
        like = str(folder) + "%"
        time.sleep(12)  # two exchanges: the last events reach the server
        summary = summarize(agent.sampler.window(start - 1, settled + 1))
        rows = server.events("WHERE endpoint_id=? AND (json_extract(details,'$.path') LIKE ? OR event_type LIKE 'agent.%') AND received_at >= ?",
                             (agent.endpoint_id, like, datetime.fromtimestamp(wall_start - 1, timezone.utc).isoformat()))
        kinds = {}
        for event_type, *_ in rows:
            kinds[event_type] = kinds.get(event_type, 0) + 1
        inspected = [json.loads(details) for event_type, _, _, details in rows if event_type == "file.inspected"]
        found = sum(1 for d in inspected if any(c.get("id") == "kz_iin" for c in d.get("classifications", [])))
        overflow = [json.loads(details) for event_type, _, _, details in rows if event_type == "agent.inspection_overflow"]
        occurred = [datetime.fromisoformat(occurred_at) for event_type, occurred_at, _, details in rows
                    if event_type == "file.inspected"]
        last_decision = max(occurred).timestamp() - wall_start if occurred else None
        result = {"files": len(files), "bytes_mb": round(sum(map(len, files.values())) / MB, 2), "write_seconds": round(written - start, 2),
                  "settled_after_s": round(settled - start, 1), "last_inspection_after_s": None if last_decision is None else round(last_decision, 1),
                  "events": kinds, "inspected": len(inspected), "with_iin_found": found, "with_iin_written": expected_secret,
                  "overflow_details": [{k: v for k, v in d.items() if k != "paths"} | {"paths_listed": len(d.get("paths", []))} for d in overflow],
                  "inspection_statuses": {}, "cpu_memory": summary}
        for d in inspected:
            key = f"{d.get('inspection_status')}/{d.get('reason') or ''}"
            result["inspection_statuses"][key] = result["inspection_statuses"].get(key, 0) + 1
        if on_medium:
            left = [n for n in files if (folder / n).exists()]
            secret_left = [n for n in left if n.startswith("iin-")]
            result |= {"left_on_medium": len(left), "iin_files_left_on_medium": len(secret_left), "quarantined": len(files) - len(left),
                       "iin_taken_off_after_write_s": timing(list(taken_off.values())) if taken_off else None}
        self.say(f"{name}: {json.dumps({k: v for k, v in result.items() if k != 'cpu_memory'}, ensure_ascii=False)}")
        self.say(f"{name} cpu/memory: {brief(summary)}")
        self.record(name, result)

    def phase_burst_folder(self):
        files = {}
        secret = 0
        for i in range(500):
            is_secret = i % 20 == 7
            secret += is_secret
            files[f"{'iin-' if is_secret else ''}note-{i:03}.txt"] = small_text(self.rng, is_secret)
        self.burst("burst-folder", self.agent.documents / "burst-folder", files, secret)

    def phase_burst_medium(self):
        files = {}
        secret = 0
        for i in range(200):
            is_secret = i % 10 == 3
            secret += is_secret
            files[f"{'iin-' if is_secret else ''}copy-{i:03}.txt"] = small_text(self.rng, is_secret)
        self.burst("burst-medium", self.agent.stick, files, secret, on_medium=True)

    def phase_burst_medium_sustained(self):
        """A copy of 1000 files onto the medium: the agent reads them one after another for more than a minute, so the
        busiest minute of the processor is measured, not estimated."""
        files = {}
        secret = 0
        for i in range(1000):
            is_secret = i % 20 == 11
            secret += is_secret
            files[f"{'iin-' if is_secret else ''}long-{i:04}.txt"] = small_text(self.rng, is_secret)
        self.burst("burst-medium-sustained", self.agent.stick, files, secret, on_medium=True)

    def larger_documents(self):
        files = {}
        picture = (SAMPLES / "kazakh-id.jpg").read_bytes()
        for i in range(4):
            for name, data in document_set(self.rng, scale=4.0, secret=(i % 2 == 0)).items():
                stem, ext = name.rsplit(".", 1)
                files[f"{'iin-' if i % 2 == 0 else ''}{stem}-{i}.{ext}"] = data
        files["id-photo-1.jpg"] = picture
        files["id-photo-2.jpg"] = picture
        files["statement-with-photo.docx"] = make_docx([prose(self.rng, RUSSIAN, 60) for _ in range(30)], picture)
        files["iin-archive.7z"] = (SAMPLES / "plain.7z").read_bytes()
        files["iin-archive.rar"] = (SAMPLES / "solid.rar").read_bytes()
        files["archive-docs.zip"] = zipped([(f"part-{n}.docx", make_docx([prose(self.rng, RUSSIAN, 60) for _ in range(200)])) for n in range(5)])
        files["encrypted.zip"] = (SAMPLES / "encrypted-aes.zip").read_bytes()
        files["big-text.txt"] = big_text(self.rng, 3 * MB, 0.5)
        return files

    def phase_burst_documents(self):
        files = self.larger_documents()
        secret = sum(1 for name in files if name.startswith("iin-"))
        self.burst("burst-documents", self.agent.documents / "burst-documents", files, secret)

    def module_samples(self):
        folder = self.work / "samples"
        folder.mkdir(parents=True, exist_ok=True)
        samples = {}
        for scale, label in ((1.0, "typical"), (8.0, "large")):
            for name, data in document_set(random.Random(7), scale=scale).items():
                stem, ext = name.rsplit(".", 1)
                samples[f"{stem}-{label}.{ext}"] = data
        picture = (SAMPLES / "kazakh-id.jpg").read_bytes()
        samples["kazakh-id.jpg"] = picture
        samples["statement-with-photo.docx"] = make_docx([prose(random.Random(8), RUSSIAN, 60) for _ in range(30)], picture)
        samples["plain.7z"] = (SAMPLES / "plain.7z").read_bytes()
        samples["solid.rar"] = (SAMPLES / "solid.rar").read_bytes()
        samples["text-1mb.txt"] = big_text(random.Random(9), 1 * MB, 0.5)
        samples["text-10mb.txt"] = big_text(random.Random(10), 10 * MB, 0.05)
        paths = {}
        for name, data in samples.items():
            (folder / name).write_bytes(data)
            paths[name] = folder / name
        return paths

    def module_environment(self):
        """The environment the agent gives its content module (dlp-content/src/inspect.rs)."""
        dist = Path(self.args.dist)
        environment = {name: os.environ[name] for name in ("PATH", "SYSTEMROOT", "WINDIR", "TEMP", "TMP", "PROGRAMDATA") if name in os.environ}
        environment |= {"DLP_INSPECT_BUDGET": "8.0", "GOMEMLIMIT": str(384 * MB // 4 * 3)}
        tesseract = dist / "ocr" / "tesseract.exe"
        if tesseract.is_file():
            languages = [lang for lang in ("kaz", "rus", "eng") if (dist / "ocr" / "tessdata" / f"{lang}.traineddata").is_file()]
            environment |= {"DLP_TESSERACT": str(tesseract), "TESSDATA_PREFIX": str(dist / "ocr" / "tessdata"), "DLP_OCR_LANGUAGES": "+".join(languages)}
        else:
            environment["DLP_TESSERACT"] = "off"
        environment["DLP_OCR_EXTRA"] = str(dist / "dlp-agent.exe")
        return environment

    def phase_module(self):
        paths = self.module_samples()
        environment = self.module_environment()
        program = str(Path(self.args.dist) / "dlp-inspect.exe")
        results = {}
        for name, path in paths.items():
            busy_before = system_busy()
            walls, cpus, peaks, answer = [], [], [], {}
            runs = 5 if name.endswith(".jpg") or "photo" in name else 10
            for _ in range(runs):
                job = Job()
                try:
                    started = time.perf_counter()
                    child = job.start([program, str(path)], env=environment, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
                    output, _ = child.communicate(timeout=60)
                    walls.append(time.perf_counter() - started)
                    cpus.append(job.accounting()["cpu"])
                    peaks.append(job.peaks()["peak_job_commit"])
                    answer = json.loads(output or b"{}")
                finally:
                    job.close()
            counts = {item.get("id"): item.get("count") for item in answer.get("classifications", []) if isinstance(item, dict)}
            if not counts and isinstance(answer.get("counts"), dict):
                counts = answer["counts"]
            busy_after = system_busy()
            results[name] = {"size_kb": round(path.stat().st_size / 1024, 1), "seconds": timing(walls), "cpu_seconds_p50": round(statistics.median(cpus), 3),
                             "peak_commit_mb_max": round(max(peaks) / MB, 1), "status": answer.get("status"), "reason": answer.get("reason"),
                             "format": answer.get("format"), "found": counts,
                             "computer_busy_percent": round((busy_after[0] - busy_before[0]) / max(1e-9, busy_after[1] - busy_before[1]) * 100, 1)}
            self.say(f"module {name}: {json.dumps(results[name], ensure_ascii=False)}")
        self.record("module", results)

    def gate_once(self, name, body, site="web.telegram.org"):
        headers = EXTENSION | {"Content-Type": "application/octet-stream", "X-DLP-Name": quote(name), "X-DLP-Site": site, "X-DLP-How": "drop",
                               "X-DLP-Size": str(len(body)), "X-DLP-Truncated": "0"}
        started = time.perf_counter()
        reply = httpx.post(f"http://127.0.0.1:{self.agent.gate_port}/v1/inspect", headers=headers, content=body, timeout=120)
        elapsed = time.perf_counter() - started
        return elapsed, reply.json() if reply.status_code == 200 else {"status_code": reply.status_code}

    def phase_gate(self):
        agent = self.agent
        settle(agent, quiet_seconds=5, timeout=120)
        hello = agent.hello()
        rng = random.Random(11)
        cases = [("1 MB text with an IIN", "список.txt", big_text(rng, MB, 0.5), 20, False),
                 ("1 MB clean text", "меню.txt", big_text(rng, MB, None), 20, True),
                 ("10 MB text with an IIN near the start", "выгрузка.txt", big_text(rng, 10 * MB, 0.05), 10, False),
                 ("10 MB clean text", "книга.txt", big_text(rng, 10 * MB, None), 10, True)]
        docs = document_set(random.Random(12), scale=1.0)
        large = document_set(random.Random(13), scale=8.0)
        picture = (SAMPLES / "kazakh-id.jpg").read_bytes()
        cases += [("docx with an IIN", "приказ.docx", docs["document.docx"], 10, False),
                  ("xlsx with an IIN", "ведомость.xlsx", docs["table.xlsx"], 10, False),
                  ("pdf with an IIN", "scan.pdf", docs["scan.pdf"], 10, False),
                  ("large docx with an IIN", "архив.docx", large["document.docx"], 5, False),
                  ("large pdf with an IIN", "scan-big.pdf", large["scan.pdf"], 5, False),
                  ("photo of an identity card (OCR)", "удостоверение.jpg", picture, 5, None)]
        start = time.monotonic()
        before = agent.sampler.window(start - 3)
        results = {"hello": hello, "cases": {}}
        for label, name, body, runs, expected in cases:
            times, verdicts = [], []
            for _ in range(runs):
                elapsed, answer = self.gate_once(name, body)
                times.append(elapsed)
                verdicts.append(answer.get("allowed"))
            wrong = 0 if expected is None else sum(1 for v in verdicts if v is not expected)
            results["cases"][label] = {"size_kb": round(len(body) / 1024, 1), "seconds": timing(times), "allowed": sorted(set(map(str, verdicts))),
                                       "unexpected_verdicts": wrong, "over_1s": sum(1 for t in times if t > TARGETS["decision_seconds"])}
            self.say(f"gate {label}: {json.dumps(results['cases'][label], ensure_ascii=False)}")
        letter = {"subject": "Список", "text": big_text(rng, 90_000, 0.5).decode("utf-8", errors="ignore"), "html_text": "", "quoted_text": "",
                  "site": "mail.kaztbu.edu.kz", "recipients": ["someone@gmail.com"]}
        times, verdicts = [], []
        for _ in range(20):
            started = time.perf_counter()
            reply = httpx.post(f"http://127.0.0.1:{agent.gate_port}/v1/message", headers=EXTENSION, json=letter, timeout=60)
            times.append(time.perf_counter() - started)
            verdicts.append(reply.json().get("allowed") if reply.status_code == 200 else reply.status_code)
        results["cases"]["letter of 90 KB with an IIN"] = {"seconds": timing(times), "allowed": sorted(set(map(str, verdicts)))}
        self.say(f"gate letter: {json.dumps(results['cases']['letter of 90 KB with an IIN'], ensure_ascii=False)}")
        results["cpu_memory"] = summarize(agent.sampler.window(start))
        results["memory_before_mb"] = round(before[-1]["ws"] / MB, 1) if before else None
        results["left_in_browser_folder"] = len(list((agent.data / "browser").glob("*"))) if (agent.data / "browser").exists() else 0
        self.record("gate", results)

    def phase_medium_decision(self):
        """A file with an IIN written to the medium: how long it stays there (the agent takes it off after the write)."""
        agent = self.agent
        settle(agent, quiet_seconds=5, timeout=120)
        rng = random.Random(14)
        cases = {"1 MB text": lambda: big_text(rng, MB, 0.5), "docx": lambda: document_set(rng, 1.0)["document.docx"],
                 "small text": lambda: small_text(rng, True)}
        results = {}
        for label, make in cases.items():
            times, sizes = [], []
            for i in range(5):
                ext = ".docx" if "docx" in label else ".txt"
                path = agent.stick / f"iin-decision-{label.replace(' ', '-')}-{i}{ext}"
                data = make()
                sizes.append(len(data))
                started = time.perf_counter()
                path.write_bytes(data)
                written = time.perf_counter()
                try:
                    wait_for(lambda: not path.exists(), 30, 0.01, "the file to leave the medium")
                    times.append(time.perf_counter() - written)
                except TimeoutError:
                    times.append(float("inf"))
                time.sleep(1.5)
            finite = [t for t in times if t != float("inf")]
            results[label] = {"size_kb": round(statistics.mean(sizes) / 1024, 1), "seconds_after_write": timing(finite) if finite else None,
                              "not_taken_off": len(times) - len(finite),
                              "over_1s": sum(1 for t in times if t > TARGETS["decision_seconds"])}
            self.say(f"medium decision {label}: {json.dumps(results[label], ensure_ascii=False)}")
        clean = agent.stick / "clean-after-decisions.txt"
        clean.write_bytes(small_text(rng, False))
        time.sleep(6)
        results["clean_file_stays"] = clean.exists()
        self.record("medium-decision", results)

    def copy_set(self):
        source = self.work / "copy-source"
        if source.exists():
            return source
        source.mkdir(parents=True)
        rng = random.Random(15)
        for i in range(280):
            (source / f"{'iin-' if i % 28 == 5 else ''}file-{i:03}.txt").write_bytes(small_text(rng, i % 28 == 5))
        for i in range(9):
            for name, data in document_set(rng, scale=4.0, secret=(i % 5 == 0)).items():
                stem, ext = name.rsplit(".", 1)
                if ext != "xlsx":
                    (source / f"{'iin-' if i % 5 == 0 else ''}{stem}-{i}.{ext}").write_bytes(data)
        (source / "export-a.txt").write_bytes(big_text(rng, 10 * MB, None))
        (source / "iin-export-b.txt").write_bytes(big_text(rng, 10 * MB, 0.1))
        return source

    def copy_once(self, source, target):
        started = time.perf_counter()
        shutil.copytree(source, target)
        return time.perf_counter() - started

    def phase_copy(self):
        """A control copy (300 files, about 30 MB) into the watched folder and onto the medium, with and without the agent."""
        agent = self.agent
        source = self.copy_set()
        files = sum(1 for _ in source.iterdir())
        size = sum(p.stat().st_size for p in source.iterdir())
        results = {"files": files, "size_mb": round(size / MB, 1), "runs": []}
        for round_number in range(3):
            for with_agent in (False, True):
                if with_agent and not agent.alive():
                    agent.start()
                    wait_for(lambda: agent.hello(), 60, 0.1, "the gate")
                    settle(agent, quiet_seconds=5, timeout=120)
                if not with_agent and agent.alive():
                    agent.stop()
                    time.sleep(2)
                for destination in ("folder", "medium"):
                    target = (agent.documents if destination == "folder" else agent.stick) / f"copy-{round_number}-{int(with_agent)}"
                    copy_started = time.monotonic()
                    seconds = self.copy_once(source, target)
                    results["runs"].append({"round": round_number, "agent": with_agent, "destination": destination, "seconds": round(seconds, 3)})
                    self.say(f"copy round {round_number} agent={with_agent} {destination}: {seconds:.3f}s")
                    if with_agent:
                        settle(agent, quiet_seconds=8, timeout=600, since=copy_started)
                    shutil.rmtree(target, ignore_errors=True)
                    if with_agent:
                        time.sleep(3)
        for destination in ("folder", "medium"):
            off = [r["seconds"] for r in results["runs"] if r["destination"] == destination and not r["agent"]]
            on = [r["seconds"] for r in results["runs"] if r["destination"] == destination and r["agent"]]
            results[destination] = {"without_agent_median_s": round(statistics.median(off), 3), "with_agent_median_s": round(statistics.median(on), 3),
                                    "slowdown_percent": round((statistics.median(on) / statistics.median(off) - 1) * 100, 1)}
        self.say(f"copy: {json.dumps({k: v for k, v in results.items() if k != 'runs'}, ensure_ascii=False)}")
        if not agent.alive():
            agent.start()
            wait_for(lambda: agent.hello(), 60, 0.1, "the gate")
        self.record("copy", results)

    def phase_offline(self):
        """Events made without the server: the queue, the processor while it is full, and how fast it is delivered."""
        agent, console, server = self.agent, self.console, self.server
        for key in ("content", "medium", "web"):
            console.retire(self.policies[key])
        retired = {self.policies[key]["id"] for key in ("content", "medium", "web")}
        try:
            wait_for(lambda: not retired & set(((console.endpoint(agent.endpoint_id) or {}).get("policy_state") or {})), 60, 1,
                     "the agent to drop the retired rules")
        except TimeoutError:
            self.say("the policy state still names retired rules after 60 s; going on (3 exchanges have passed)")
        agent.stop()
        nobody = f"http://127.0.0.1:{free_port()}"
        agent.start(server_url=nobody)
        wait_for(lambda: agent.hello(), 60, 0.1, "the gate")
        time.sleep(5)
        empty = summarize(agent.sampler.window(time.monotonic() - 4))
        before = server.count(agent.endpoint_id)
        folder = agent.documents / "offline"
        folder.mkdir(exist_ok=True)
        rng = random.Random(16)
        start = time.monotonic()
        count = self.args.offline_files
        for i in range(count):
            (folder / f"offline-{i:05}.txt").write_bytes(small_text(rng, False)[:600])
        written = time.monotonic() - start
        settle(agent, quiet_seconds=8, timeout=600, since=start)
        queue_rows, dropped = self.queue_state()
        self.say(f"offline: {count} files in {written:.1f}s, queue {queue_rows} events, dropped {dropped}")
        idle_start = time.monotonic()
        time.sleep(self.args.full_queue_seconds)
        full = summarize(agent.sampler.window(idle_start))
        self.say(f"idle with a full queue: {brief(full)}")
        agent.stop()
        server_cpu_before = server.cpu()
        started = agent.start()
        gate = wait_for(lambda: agent.hello() and time.monotonic(), 120, 0.05, "the gate with a full queue")
        timeline, last_count, last_change = [], before, time.monotonic()
        while time.monotonic() - last_change < 20 and time.monotonic() - started < 900:
            current = server.count(agent.endpoint_id)
            if current != last_count:
                last_count, last_change = current, time.monotonic()
            timeline.append((round(time.monotonic() - started, 2), current - before))
            time.sleep(0.5)
        delivered = last_count - before
        first_at = next((t for t, n in timeline if n > 0), None)
        last_at = next((t for t, n in timeline if n == delivered), None)
        rate = delivered / (last_at - first_at) if first_at is not None and last_at and last_at > first_at else None
        overflow = server.events("WHERE endpoint_id=? AND event_type='agent.queue_overflow'", (agent.endpoint_id,))
        result = {"files_written": count, "write_seconds": round(written, 1), "queue_rows_before_delivery": queue_rows, "queue_dropped_counter": dropped,
                  "idle_empty_queue_short": empty, "idle_full_queue": full, "restart_gate_ready_s": round(gate - started, 2),
                  "delivered_events": delivered, "first_delivery_after_start_s": first_at, "all_delivered_after_start_s": last_at,
                  "events_per_second": None if rate is None else round(rate, 1), "server_cpu_seconds_during_delivery": round((server.cpu() or 0) - (server_cpu_before or 0), 2),
                  "queue_overflow_events": [json.loads(d) for *_, d in overflow], "timeline": timeline[:: max(1, len(timeline) // 60)]}
        self.say(f"offline delivery: {json.dumps({k: v for k, v in result.items() if k not in ('timeline', 'idle_full_queue', 'idle_empty_queue_short')}, ensure_ascii=False)}")
        self.record("offline", result)

    def queue_state(self):
        path = self.agent.data / "queue.db"
        try:
            connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=30)
            try:
                rows = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
                dropped = connection.execute("SELECT value FROM counters WHERE name='dropped'").fetchone()[0]
                return rows, dropped
            finally:
                connection.close()
        except sqlite3.Error as error:
            return f"unreadable: {error}", None

    # --- the whole run ---

    def execute(self):
        phases = [p.strip() for p in self.args.phases.split(",") if p.strip()]
        unknown = [p for p in phases if p not in ALL_PHASES + EXTRA_PHASES]
        if unknown:
            raise SystemExit("unknown phases: " + ", ".join(unknown) + "; known: " + ", ".join(ALL_PHASES + EXTRA_PHASES))
        try:
            self.prepare()
            self.phase_startup()  # every other phase needs the registered agent
            for phase in phases:
                if phase == "startup":
                    continue
                self.say(f"--- {phase}")
                if phase == "idle":
                    self.idle("idle", self.args.idle_seconds)
                elif phase == "final-idle":
                    self.idle("final-idle", min(60, self.args.idle_seconds))
                else:
                    getattr(self, "phase_" + phase.replace("-", "_"))()
            self.results["agent_journal_tail"] = self.agent.journal(1500)
        finally:
            if self.agent:
                self.agent.stop()
            self.server.stop()
            self.results["finished"] = datetime.now(timezone.utc).isoformat()
            self.save()


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--server", required=True, help="dlp-server program to run (a build of a known commit)")
    parser.add_argument("--dist", default=os.getenv("DLP_AGENT_DIST", str(ROOT / "agent" / "dist")), help="agent package folder")
    parser.add_argument("--work", default=None, help="work folder (made if missing; a temporary one by default)")
    parser.add_argument("--port", type=int, default=0, help="port of the throwaway server (a free one by default)")
    parser.add_argument("--phases", default=",".join(ALL_PHASES))
    parser.add_argument("--idle-seconds", type=int, default=120)
    parser.add_argument("--offline-files", type=int, default=6000)
    parser.add_argument("--full-queue-seconds", type=int, default=60)
    parser.add_argument("--out", default="footprint.json")
    parser.add_argument("--keep", action="store_true", help="keep the work folder")
    args = parser.parse_args()
    if os.name != "nt":
        sys.exit("the agent is a Windows program")
    made = args.work is None
    args.work = args.work or str(Path(os.getenv("TEMP", ".")) / f"dlp-footprint-{os.urandom(3).hex()}")
    args.port = args.port or free_port()
    run = Run(args)
    try:
        run.execute()
    finally:
        if made and not args.keep:
            shutil.rmtree(args.work, ignore_errors=True)
    print(f"results: {Path(args.out).resolve()}")


if __name__ == "__main__":
    main()
