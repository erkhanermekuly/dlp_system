#!/usr/bin/env python3
"""Repeatable load test of dlp-server (TZ 2.1: acceptance test 15, section 10, design flow of section 8.2).

The script enrols synthetic agents with enrolment tokens, publishes a few realistic policies, then lets every agent run
the cycle of the Windows agent (GET /agents/policy, POST /agents/heartbeat, POST /agents/events:batch with the events
that happened since the last cycle) while a few console users poll what the console polls (the counters of the top
bar every 15 s, the overview, the event list with filters, the incident list and the operational alerts every 60 s).
For every route it measures p50/p95/p99/max latency, throughput and errors, and samples CPU and memory of the server
process. A stress ramp then doubles the agents until the p95 of event intake passes 2 s or more than 1 % of the
agent requests fail.

    # a throwaway server of a given build on SQLite (the folder keeps the database, the keys and the log)
    python server/load/load_profile.py --binary dlp-server.exe --workdir C:/tmp/load --agents 500 --duration 480

    # the same build on an empty PostgreSQL database
    python server/load/load_profile.py --binary dlp-server.exe --database postgresql+psycopg://dlp_test@127.0.0.1:5432/dlp_load

    # a server that already runs (its administrator password in DLP_LOAD_ADMIN_PASSWORD)
    python server/load/load_profile.py --url http://127.0.0.1:8000 --sample-pid server=1234

    # stress ramp after the steady phase: 1000, 2000, 4000 ... agents, 120 s each
    python server/load/load_profile.py --binary dlp-server.exe --ramp --ramp-max-agents 32000

    # two reports side by side
    python server/load/load_profile.py --compare before.json after.json

Everything sent is synthetic: computer names, accounts, file names, hashes and identifiers are made up here. The
script needs Python 3.10+ and httpx; nothing else. See README.md in this folder.
"""

from __future__ import annotations

import argparse
import asyncio
import collections
import ctypes
import hashlib
import json
import math
import multiprocessing
import os
import platform
import random
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import httpx

API = "/api/v1"
AGENT_VERSION = "0.9.3"
AGENT_TIMEOUT = 30.0  # the Windows agent gives every request 30 s
MAX_BATCH = 100  # events per batch, as the agent sends them
MAX_BATCHES_PER_CYCLE = 10
QUEUE_LIMIT = 10000  # the queue of the agent keeps at most this many events
CAPABILITIES = ["usb.audit", "file.audit", "usb.policy", "file.classification", "user.notice", "removable.write.audit",
                "file.quarantine", "web.upload", "media.eject", "device.audit", "command.audit", "selfprotect",
                "selfprotect.service", "selfprotect.guard", "app.control", "app.transfers", "intercept.standard", "clipboard.ai"]
DEPARTMENTS = [("REK", "Ректорат"), ("BUH", "Бухгалтерия"), ("HR", "Отдел кадров"), ("FIT", "Деканат ФИТ"),
               ("ECO", "Деканат экономики"), ("ADM", "Приёмная комиссия"), ("LIB", "Библиотека"),
               ("LAB1", "Компьютерный класс 1"), ("LAB2", "Компьютерный класс 2"), ("SCI", "Научный отдел")]
POLICY_TAG = "Нагрузка"
POLICIES = [
    # The classifier of individual identification numbers on files anywhere: the agent reports counts per document.
    {"key": "iin", "name": POLICY_TAG + ": ИИН в документах", "description": "Синтетическая политика нагрузочного профиля",
     "channel": "file", "category": "personal_data", "condition": "classifier", "value": "kz_iin", "severity": "high",
     "mode": "alert", "create_incident": True, "inspect_content": True, "notify_user": True, "location": "any"},
    # Removable storage that is not on the trusted list.
    {"key": "usb", "name": POLICY_TAG + ": USB-носитель без разрешения", "description": "Синтетическая политика нагрузочного профиля",
     "channel": "usb", "category": "confidential", "condition": "untrusted", "value": "", "severity": "medium",
     "mode": "alert", "create_incident": True, "inspect_content": False, "notify_user": False, "location": "any"},
    # Marked documents sent to sites.
    {"key": "web", "name": POLICY_TAG + ": гриф в файлах для сайтов", "description": "Синтетическая политика нагрузочного профиля",
     "channel": "web", "category": "confidential", "condition": "keyword", "value": "конфиденциально,для служебного пользования,құпия",
     "severity": "medium", "mode": "alert", "create_incident": True, "inspect_content": False, "notify_user": False, "location": "any"},
]

# ---------------------------------------------------------------- synthetic content


def iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="microseconds")


def console_stamp(moment: datetime) -> str:
    """A moment the way the console sends period bounds (toISOString with six digits)."""
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f") + "+00:00"


DOC_WORDS = ["Отчёт", "Приказ", "Ведомость", "План", "Смета", "Договор", "Список_группы", "Расписание", "Протокол", "Заявление",
             "Справка", "Учебный_план", "Статья", "Диплом", "Презентация", "Акт", "Служебная_записка"]
EXTENSIONS = [("docx", 0.34), ("xlsx", 0.24), ("pdf", 0.22), ("pptx", 0.06), ("txt", 0.06), ("zip", 0.04), ("jpg", 0.04)]


def library(seed: int = 20261123, size: int = 400) -> list[dict]:
    """Documents that circulate in the university: the same files reach many computers (and the hash search)."""
    rng = random.Random(seed)
    out = []
    for n in range(size):
        ext = rng.choices([e for e, _ in EXTENSIONS], [w for _, w in EXTENSIONS])[0]
        name = f"{rng.choice(DOC_WORDS)}_{2025 + n % 2}_{n:04d}.{ext}"
        out.append({"name": name, "ext": ext, "size": int(rng.lognormvariate(11.5, 1.2)), "sha256": hashlib.sha256(f"load-doc-{n}".encode()).hexdigest()})
    return out


DOCS = library()
STICKS = [("Kingston DataTraveler 3.0", "Kingston"), ("SanDisk Ultra Fit", "SanDisk"), ("Transcend JetFlash 790", "Transcend"),
          ("Samsung BAR Plus", "Samsung"), ("Verbatim Store n Go", "Verbatim")]
SITES = ["drive.google.com", "onedrive.live.com", "mail.kaztbu.edu.kz", "docs.google.com", "disk.yandex.kz", "web.telegram.org"]
PRINTERS = ["HP LaserJet Pro M404 (Деканат)", "Canon i-SENSYS MF443 (Бухгалтерия)", "Kyocera ECOSYS P2040 (Библиотека)"]
# The everyday mix of one workstation (events that match no rule); weights sum to 1.
ORDINARY = [("file.created", 0.34), ("file.modified", 0.22), ("file.deleted", 0.08), ("file.renamed", 0.04), ("file.inspected", 0.14),
            ("web.upload", 0.06), ("print.document", 0.04), ("file.removable_write", 0.04), ("usb.volume_removed", 0.02), ("app.launched", 0.02)]
# Events that match one of the policies above; weights sum to 1.
SENSITIVE = [("file.inspected", 0.5), ("web.upload", 0.25), ("usb.volume_connected", 0.25)]


def stick(rng: random.Random) -> dict:
    model, vendor = rng.choice(STICKS)
    serial = "%016X" % rng.getrandbits(64)
    return {"serial": serial, "model": model, "vendor": vendor, "transport": "usb", "removable": True,
            "pnp_device_id": f"USBSTOR\\DISK&VEN_{vendor.upper()}&PROD_FLASH\\{serial}&0"}


def make_event(rng: random.Random, agent: dict, sensitive: bool, moment: datetime, iin_version: int | None) -> dict:
    kinds = SENSITIVE if sensitive else ORDINARY
    kind = rng.choices([k for k, _ in kinds], [w for _, w in kinds])[0]
    doc = rng.choice(DOCS)
    folder = rng.choice(["Documents", "Desktop", "Downloads"])
    path = f"C:\\Users\\{agent['login']}\\{folder}\\{doc['name']}"
    d: dict = {}
    if kind in ("file.created", "file.modified", "file.deleted", "file.renamed"):
        d = {"path": path, "operation": kind.split(".")[1], "size": doc["size"], "inspection_status": "not_inspected",
             "enforcement_status": "audit", "network_share": False}
    elif kind == "file.inspected":
        found = [{"id": "kz_iin", "count": rng.randint(1, 40)}] if sensitive else []
        d = {"path": path, "inspection_status": "inspected", "classifications": found, "key_containers": [],
             "local_rule_matches": [{"policy_id": agent["policies"]["iin"], "version": iin_version}] if sensitive and iin_version and agent["policies"].get("iin") else [],
             "rule_errors": [], "enforcement_status": "audit", "reason": "", "format": doc["ext"], "size": doc["size"], "sha256": doc["sha256"]}
    elif kind == "web.upload":
        name = ("Ведомость_конфиденциально_" + doc["name"]) if sensitive else doc["name"]
        d = {"domain": rng.choice(SITES), "url": "https://" + rng.choice(SITES) + "/upload", "filename": name, "size": doc["size"],
             "browser": rng.choice(["chrome", "msedge"]), "inspection_status": "inspected", "classifications": [], "enforcement_status": "audit"}
    elif kind == "print.document":
        d = {"printer": rng.choice(PRINTERS), "document": doc["name"], "pages": rng.randint(1, 30), "copies": 1, "inspection_status": "not_inspected"}
    elif kind == "file.removable_write":
        medium = agent["stick"]
        d = {"path": "E:\\" + doc["name"], "operation": "created", "size": doc["size"], "inspection_status": "not_inspected",
             "enforcement_status": "audit", **medium}
    elif kind == "usb.volume_removed":
        d = {"serial": agent["stick"]["serial"], "removable": True}
    elif kind == "usb.volume_connected":
        d = {**stick(rng), "drive": "E:", "volume_label": "USB", "size_bytes": rng.choice([16, 32, 64, 128]) * 10**9}
    elif kind == "app.launched":
        program = rng.choice(["chrome.exe", "winword.exe", "excel.exe", "1cv8.exe", "acrord32.exe"])
        d = {"application": "", "program": program, "path": "C:\\Program Files\\" + program}
    return {"event_id": str(uuid.UUID(int=rng.getrandbits(128), version=4)), "event_type": kind, "occurred_at": iso(moment),
            "username": agent["username"], "details": d}


def poisson(rng: random.Random, lam: float) -> int:
    if lam <= 0:
        return 0
    if lam > 30:
        return max(0, int(round(rng.gauss(lam, math.sqrt(lam)))))
    limit, k, p = math.exp(-lam), 0, 1.0
    while True:
        p *= rng.random()
        if p <= limit:
            return k
        k += 1


def receipt(policy: dict) -> str:
    """The status with which the Windows agent confirms a published rule (worker.rs receipt, dlp_media::feedback)."""
    channel, mode, location, condition = policy.get("channel"), policy.get("mode"), policy.get("location"), policy.get("condition")
    if channel == "app":
        return "program" if mode == "block" else "audit"
    if mode != "block":
        return "audit"
    if channel == "file" and location in ("removable", "untrusted_removable"):
        return "quarantine"
    if channel == "web":
        return "browser"
    if channel == "usb" and condition == "untrusted":
        return "eject"
    return "configured_pending_test"


# ---------------------------------------------------------------- measurement


class Recorder:
    """Latencies and outcomes per route, with the moment each request started (seconds after the phase start)."""

    def __init__(self, origin: float):
        self.origin = origin
        self.samples: dict[str, list] = collections.defaultdict(list)
        self.failures: collections.Counter = collections.Counter()
        self.counters: collections.Counter = collections.Counter()

    async def call(self, client: httpx.AsyncClient, route: str, method: str, url: str, parse: bool = True, **options):
        started = time.perf_counter()
        status, body, reason = -1, None, ""
        try:
            response = await client.request(method, url, **options)
            status = response.status_code
            if status < 400 and parse:
                try:
                    body = response.json()
                except ValueError:
                    body = None
            else:
                reason = f"HTTP {status}"
        except httpx.TimeoutException:
            reason = "timeout"
        except httpx.HTTPError as error:
            reason = type(error).__name__
        elapsed = time.perf_counter() - started
        self.samples[route].append((started - self.origin, elapsed, status))
        if reason:
            self.failures[(route, reason)] += 1
        return status, body

    def export(self) -> dict:
        return {"samples": dict(self.samples), "failures": [[r, k, n] for (r, k), n in self.failures.items()], "counters": dict(self.counters)}


def merge(parts: list[dict]) -> dict:
    samples: dict[str, list] = collections.defaultdict(list)
    failures: collections.Counter = collections.Counter()
    counters: collections.Counter = collections.Counter()
    for part in parts:
        for route, items in part["samples"].items():
            samples[route].extend(items)
        for route, reason, n in part["failures"]:
            failures[(route, reason)] += n
        counters.update(part["counters"])
    return {"samples": samples, "failures": failures, "counters": counters}


def percentile(sorted_values: list[float], q: float) -> float:
    if not sorted_values:
        return float("nan")
    return sorted_values[min(len(sorted_values) - 1, max(0, math.ceil(q * len(sorted_values)) - 1))]


def summarize(merged: dict, duration: float) -> dict:
    out = {}
    for route, items in sorted(merged["samples"].items()):
        latencies = sorted(item[1] for item in items)
        errors = sum(1 for item in items if item[2] < 0 or item[2] >= 400)
        out[route] = {"requests": len(items), "errors": errors, "error_rate": round(errors / len(items), 4) if items else 0.0,
                      "rps": round(len(items) / duration, 2) if duration > 0 else None,
                      "p50_ms": round(percentile(latencies, 0.50) * 1000, 1), "p95_ms": round(percentile(latencies, 0.95) * 1000, 1),
                      "p99_ms": round(percentile(latencies, 0.99) * 1000, 1), "max_ms": round(latencies[-1] * 1000, 1) if latencies else None,
                      "mean_ms": round(sum(latencies) / len(latencies) * 1000, 1) if latencies else None}
    reasons: dict[str, dict] = collections.defaultdict(dict)
    for (route, reason), n in merged["failures"].items():
        reasons[route][reason] = n
    for route, why in reasons.items():
        if route in out:
            out[route]["failures"] = why
    return out


def timeline(merged: dict, route: str, bucket: float = 10.0) -> list[dict]:
    """p95 of one route per bucket of seconds: periodic stalls (a background pass every minute) show up here."""
    buckets: dict[int, list[float]] = collections.defaultdict(list)
    for started, elapsed, _ in merged["samples"].get(route, []):
        buckets[int(started // bucket)].append(elapsed)
    return [{"t": int(k * bucket), "n": len(v), "p95_ms": round(percentile(sorted(v), 0.95) * 1000, 1), "max_ms": round(max(v) * 1000, 1)}
            for k, v in sorted(buckets.items())]


# ---------------------------------------------------------------- CPU and memory of processes (no psutil)


class ProcessTree:
    """CPU seconds and memory of a process and its descendants of the same program (PostgreSQL backends)."""

    def __init__(self, pid: int):
        self.pid = pid
        self.windows = sys.platform == "win32"
        if self.windows:
            self._setup_windows()

    def _setup_windows(self):
        from ctypes import wintypes

        class FILETIME(ctypes.Structure):
            _fields_ = [("lo", wintypes.DWORD), ("hi", wintypes.DWORD)]

        class MEMORY(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD), ("PageFaultCount", wintypes.DWORD), ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t), ("QuotaPeakPagedPoolUsage", ctypes.c_size_t), ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t), ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t), ("PeakPagefileUsage", ctypes.c_size_t), ("PrivateUsage", ctypes.c_size_t)]

        class ENTRY(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD), ("th32ProcessID", wintypes.DWORD),
                        ("th32DefaultHeapID", ctypes.c_void_p), ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                        ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", ctypes.c_long), ("dwFlags", wintypes.DWORD),
                        ("szExeFile", ctypes.c_wchar * 260)]

        self.FILETIME, self.MEMORY, self.ENTRY = FILETIME, MEMORY, ENTRY
        k = ctypes.WinDLL("kernel32", use_last_error=True)
        k.OpenProcess.restype = wintypes.HANDLE
        k.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
        k.GetProcessTimes.argtypes = [wintypes.HANDLE] + [ctypes.POINTER(FILETIME)] * 4
        k.K32GetProcessMemoryInfo.argtypes = [wintypes.HANDLE, ctypes.POINTER(MEMORY), wintypes.DWORD]
        k.CloseHandle.argtypes = [wintypes.HANDLE]
        k.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        k.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
        k.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ENTRY)]
        k.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(ENTRY)]
        self.k = k

    def _members_windows(self) -> list[int]:
        snapshot = self.k.CreateToolhelp32Snapshot(0x2, 0)
        if not snapshot or snapshot == ctypes.c_void_p(-1).value:
            return [self.pid]
        entry = self.ENTRY()
        entry.dwSize = ctypes.sizeof(self.ENTRY)
        table, names = collections.defaultdict(list), {}
        ok = self.k.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            table[entry.th32ParentProcessID].append(entry.th32ProcessID)
            names[entry.th32ProcessID] = entry.szExeFile.lower()
            ok = self.k.Process32NextW(snapshot, ctypes.byref(entry))
        self.k.CloseHandle(snapshot)
        own = names.get(self.pid)
        members, todo = [self.pid], [self.pid]
        while todo:
            for child in table.get(todo.pop(), []):
                if child not in members and names.get(child) == own:
                    members.append(child)
                    todo.append(child)
        return members

    def sample(self) -> dict | None:
        """{"cpu": seconds of CPU so far, "rss": bytes of working set, "private": bytes committed, "processes": n}."""
        if self.windows:
            cpu = rss = private = 0
            alive = 0
            for pid in self._members_windows():
                handle = self.k.OpenProcess(0x1000 | 0x0010, False, pid)
                if not handle:
                    continue
                try:
                    c, e, kt, ut = self.FILETIME(), self.FILETIME(), self.FILETIME(), self.FILETIME()
                    if self.k.GetProcessTimes(handle, ctypes.byref(c), ctypes.byref(e), ctypes.byref(kt), ctypes.byref(ut)):
                        cpu += ((kt.hi << 32 | kt.lo) + (ut.hi << 32 | ut.lo)) / 1e7
                        alive += 1
                    memory = self.MEMORY()
                    memory.cb = ctypes.sizeof(self.MEMORY)
                    if self.k.K32GetProcessMemoryInfo(handle, ctypes.byref(memory), memory.cb):
                        rss += memory.WorkingSetSize
                        private += memory.PrivateUsage
                finally:
                    self.k.CloseHandle(handle)
            return {"cpu": cpu, "rss": rss, "private": private, "processes": alive} if alive else None
        # Linux: /proc
        tick = os.sysconf("SC_CLK_TCK")
        try:
            own = Path(f"/proc/{self.pid}/comm").read_text().strip()
        except OSError:
            return None
        members = [self.pid]
        for entry in Path("/proc").iterdir():
            if entry.name.isdigit():
                try:
                    fields = (entry / "stat").read_text().rsplit(")", 1)[1].split()
                    if int(fields[1]) in members and (entry / "comm").read_text().strip() == own:
                        members.append(int(entry.name))
                except (OSError, IndexError, ValueError):
                    continue
        cpu = rss = 0
        for pid in members:
            try:
                fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
                cpu += (int(fields[11]) + int(fields[12])) / tick
                for line in Path(f"/proc/{pid}/status").read_text().splitlines():
                    if line.startswith("VmRSS:"):
                        rss += int(line.split()[1]) * 1024
            except (OSError, IndexError, ValueError):
                continue
        return {"cpu": cpu, "rss": rss, "private": rss, "processes": len(members)}


def system_times() -> tuple[float, float] | None:
    """(busy seconds, total seconds) of all processors since boot."""
    if sys.platform == "win32":
        from ctypes import wintypes

        class FILETIME(ctypes.Structure):
            _fields_ = [("lo", wintypes.DWORD), ("hi", wintypes.DWORD)]

        idle, kernel, user = FILETIME(), FILETIME(), FILETIME()
        if not ctypes.windll.kernel32.GetSystemTimes(ctypes.byref(idle), ctypes.byref(kernel), ctypes.byref(user)):
            return None
        value = lambda f: (f.hi << 32 | f.lo) / 1e7  # noqa: E731
        total = value(kernel) + value(user)  # kernel time includes idle time
        return total - value(idle), total
    try:
        fields = [float(x) for x in Path("/proc/stat").read_text().splitlines()[0].split()[1:]]
        idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
        return sum(fields) - idle, sum(fields)
    except (OSError, ValueError):
        return None


class Sampler(threading.Thread):
    """Samples the watched process trees and the whole machine every `every` seconds."""

    def __init__(self, watched: dict[str, int], every: float = 2.0):
        super().__init__(daemon=True)
        self.trees = {name: ProcessTree(pid) for name, pid in watched.items()}
        self.every, self.rows, self.lock, self.halt = every, [], threading.Lock(), threading.Event()

    def run(self):
        while not self.halt.is_set():
            row = {"t": time.time(), "system": system_times()}
            for name, tree in self.trees.items():
                row[name] = tree.sample()
            with self.lock:
                self.rows.append(row)
            self.halt.wait(self.every)

    def stop(self):
        self.halt.set()

    def window(self, start: float, end: float) -> dict:
        """Average and peak use of each watched tree between two moments (time.time())."""
        with self.lock:
            rows = [row for row in self.rows if start <= row["t"] <= end]
        out = {"cpus": os.cpu_count()}
        if len(rows) < 2:
            return out
        first, last = rows[0], rows[-1]
        span = last["t"] - first["t"]
        if first["system"] and last["system"]:
            busy, total = last["system"][0] - first["system"][0], last["system"][1] - first["system"][1]
            out["machine_cpu_percent"] = round(100 * busy / total, 1) if total > 0 else None
        for name in self.trees:
            series = [(row["t"], row[name]) for row in rows if row.get(name)]
            if len(series) < 2:
                continue
            peaks = [(b[1]["cpu"] - a[1]["cpu"]) / (b[0] - a[0]) for a, b in zip(series, series[1:]) if b[0] > a[0]]
            used = series[-1][1]["cpu"] - series[0][1]["cpu"]
            out[name] = {"cpu_cores_avg": round(used / span, 2) if span > 0 else None, "cpu_cores_peak": round(max(peaks), 2) if peaks else None,
                         "cpu_percent_of_machine": round(100 * used / span / (os.cpu_count() or 1), 1) if span > 0 else None,
                         "rss_mb_peak": round(max(s[1]["rss"] for s in series) / 2**20, 1), "rss_mb_end": round(series[-1][1]["rss"] / 2**20, 1),
                         "private_mb_peak": round(max(s[1]["private"] for s in series) / 2**20, 1), "processes_peak": max(s[1]["processes"] for s in series)}
        return out


# ---------------------------------------------------------------- the agents (run in worker processes)


def client_for(base: str, connections: int) -> httpx.AsyncClient:
    limits = httpx.Limits(max_connections=connections, max_keepalive_connections=connections, keepalive_expiry=60)
    return httpx.AsyncClient(base_url=base, timeout=httpx.Timeout(AGENT_TIMEOUT), limits=limits, trust_env=False)


async def lag_probe(stop_at: float, out: list):
    """How late the event loop of this process wakes up: a generator that cannot keep up inflates every latency."""
    loop = asyncio.get_running_loop()
    while loop.time() < stop_at:
        before = loop.time()
        await asyncio.sleep(0.5)
        out.append(loop.time() - before - 0.5)


async def run_agents(config: dict) -> dict:
    loop = asyncio.get_running_loop()
    wall_start, duration, cycle = config["start"], config["duration"], config["cycle"]
    start = loop.time() + (wall_start - time.time())
    end = start + duration
    recorder = Recorder(origin=time.perf_counter() + (wall_start - time.time()))
    rate = config["events_per_day"] / (config["work_hours"] * 3600.0)
    lags: list[float] = []
    undelivered = [0]

    async with client_for(config["base"], config["connections"]) as client:

        async def agent_loop(agent: dict):
            rng = random.Random(f"{config['seed']}:{agent['endpoint_id']}:{wall_start}")
            headers = {"Authorization": "Bearer " + agent["token"], "X-Forwarded-For": agent["ip"]}
            await asyncio.sleep(max(0.0, start + rng.random() * cycle - loop.time()))
            pending: collections.deque = collections.deque()
            generated_until = loop.time() - cycle  # as if the agent had been running before the phase
            versions: dict[str, dict] = {}
            backoff = 5.0
            while loop.time() < end:
                now = loop.time()
                for _ in range(poisson(rng, rate * (now - generated_until))):
                    happened = datetime.now(timezone.utc) - timedelta(seconds=rng.random() * max(1.0, now - generated_until))
                    iin = versions.get(agent["policies"].get("iin", ""), {}).get("version")
                    pending.append(make_event(rng, agent, rng.random() < config["match_share"], happened, iin))
                generated_until = now
                while len(pending) > QUEUE_LIMIT:
                    pending.popleft()
                    recorder.counters["queue_overflow"] += 1
                failed = False
                if config["policy_poll"]:
                    status, body = await recorder.call(client, "GET /agents/policy", "GET", API + "/agents/policy", headers=headers)
                    if status == 200 and isinstance(body, dict):
                        versions = {p["id"]: {"version": p.get("version", 0), "status": receipt(p), "note": "Configuration is not proof of a prevented operation"}
                                    for p in body.get("policies", []) if isinstance(p, dict) and "id" in p}
                    elif status < 0 or status >= 500:
                        failed = True
                if not failed:
                    status, _ = await recorder.call(client, "POST /agents/heartbeat", "POST", API + "/agents/heartbeat", headers=headers, json={
                        "username": agent["username"], "user_groups": ["KAZTBU\\Domain Users", "KAZTBU\\" + agent["department_code"]],
                        "agent_version": AGENT_VERSION, "policy_state": versions, "capabilities": CAPABILITIES})
                    failed = status < 0
                if not failed:
                    for _ in range(MAX_BATCHES_PER_CYCLE):
                        if not pending:
                            break
                        batch = [pending[i] for i in range(min(MAX_BATCH, len(pending)))]
                        status, body = await recorder.call(client, "POST /agents/events:batch", "POST", API + "/agents/events:batch",
                                                           headers=headers, json={"events": batch})
                        if status != 200 or not isinstance(body, dict):
                            failed = status < 0 or status >= 500
                            break
                        taken = set(body.get("accepted", [])) | set(body.get("duplicates", []))
                        recorder.counters["events_accepted"] += len(body.get("accepted", []))
                        recorder.counters["events_duplicate"] += len(body.get("duplicates", []))
                        recorder.counters["notices"] += len(body.get("notices", []))
                        kept = [event for event in batch if event["event_id"] not in taken]
                        for _ in batch:
                            pending.popleft()
                        pending.extendleft(reversed(kept))
                        if kept:
                            break
                # The agent waits its poll interval after a good cycle and backs off (5 s, doubling up to 300 s) after a failed one.
                if failed:
                    pause, backoff = backoff, min(backoff * 2, 300.0)
                    recorder.counters["cycles_failed"] += 1
                else:
                    pause, backoff = cycle, 5.0
                    recorder.counters["cycles"] += 1
                await asyncio.sleep(max(0.0, min(pause, end - loop.time())))
            undelivered[0] += len(pending)

        tasks = [asyncio.create_task(agent_loop(agent)) for agent in config["agents"]]
        probe = asyncio.create_task(lag_probe(end, lags))
        await asyncio.gather(*tasks)
        await probe
    recorder.counters["events_undelivered"] += undelivered[0]
    result = recorder.export()
    result["lag"] = {"max_ms": round(max(lags) * 1000, 1) if lags else None, "p95_ms": round(percentile(sorted(lags), 0.95) * 1000, 1) if lags else None}
    return result


async def run_enrolment(config: dict) -> dict:
    """Registers computers with their tokens; returns the credentials of each."""
    recorder = Recorder(origin=time.perf_counter())
    done: list[dict] = []
    queue: asyncio.Queue = asyncio.Queue()
    for spec in config["specs"]:
        queue.put_nowait(spec)

    async with client_for(config["base"], config["concurrency"]) as client:

        async def worker():
            while not queue.empty():
                spec = queue.get_nowait()
                for attempt in range(8):
                    status, body = await recorder.call(client, "POST /agents/enroll", "POST", API + "/agents/enroll", headers={"X-Forwarded-For": spec["ip"]}, json={
                        "token": spec["enrolment_token"], "hostname": spec["hostname"], "username": spec["username"], "os": "Microsoft Windows 11 Pro 10.0.26100",
                        "agent_version": AGENT_VERSION, "agent_key": spec["agent_key"]})
                    if status in (200, 201) and isinstance(body, dict):
                        done.append({**{k: v for k, v in spec.items() if k not in ("enrolment_token", "agent_key")},
                                     "endpoint_id": body["endpoint_id"], "token": body["agent_token"]})
                        break
                    # A server that does not trust X-Forwarded-For limits registrations to 20 a minute per address.
                    await asyncio.sleep(15 if status == 429 else 1 + attempt)

        await asyncio.gather(*[worker() for _ in range(config["concurrency"])])
    result = recorder.export()
    result["agents"] = done
    return result


async def run_prefill(config: dict) -> dict:
    """History for the console queries: batches of 100 events of the past days, as fast as `concurrency` allows."""
    recorder = Recorder(origin=time.perf_counter())
    rng = random.Random(config["seed"])
    remaining = [config["batches"]]
    now = datetime.now(timezone.utc)
    days = config["days"]

    async with client_for(config["base"], config["concurrency"]) as client:

        async def worker():
            while remaining[0] > 0:
                remaining[0] -= 1
                agent = rng.choice(config["agents"])
                events = [make_event(rng, agent, rng.random() < config["match_share"], now - timedelta(seconds=rng.random() * days * 86400), None)
                          for _ in range(MAX_BATCH)]
                headers = {"Authorization": "Bearer " + agent["token"], "X-Forwarded-For": agent["ip"]}
                status, body = await recorder.call(client, "POST /agents/events:batch (prefill)", "POST", API + "/agents/events:batch", headers=headers, json={"events": events})
                if status == 200 and isinstance(body, dict):
                    recorder.counters["events_accepted"] += len(body.get("accepted", []))

        await asyncio.gather(*[worker() for _ in range(config["concurrency"])])
    return recorder.export()


def worker_entry(kind: str, config: dict) -> dict:
    """Entry of a worker process: one slice of the agents for one phase."""
    runner = {"agents": run_agents, "enrol": run_enrolment, "prefill": run_prefill}[kind]
    return asyncio.run(runner(config))


# ---------------------------------------------------------------- the console users (run in the main process)


class Console:
    """One person at the console: a session of its own, the requests of the pages the console keeps refreshing."""

    def __init__(self, base: str, username: str, password: str, number: int, context: dict):
        self.base, self.username, self.password, self.number, self.context = base, username, password, number, context
        self.client = httpx.AsyncClient(base_url=base, timeout=httpx.Timeout(60.0), trust_env=False)

    async def login(self) -> None:
        response = await self.client.post(API + "/auth/login", json={"username": self.username, "password": self.password})
        if response.status_code != 200:
            raise RuntimeError(f"console sign-in refused: HTTP {response.status_code} {response.text[:200]}")

    async def get(self, recorder: Recorder, route: str, url: str, background: bool = True):
        headers = {"X-DLP-Background": "1"} if background else {}
        status, body = await recorder.call(self.client, route, "GET", url, parse=False, headers=headers)
        if status == 401:
            await self.login()  # a session that ended (idle limit): the person signs in again
        return status, body

    def event_filters(self) -> list[tuple[str, str]]:
        c = self.context
        today = console_stamp(datetime.now().astimezone().replace(hour=0, minute=0, second=0, microsecond=0))
        return [("GET /events [no filter]", ""), ("GET /events [severity=high]", "&severity=high"), ("GET /events [channel=usb]", "&channel=usb"),
                ("GET /events [username]", "&username=" + quote(c["username"], safe="")),
                ("GET /events [since=today]", "&since=" + quote(today, safe="")),
                ("GET /events [q=hostname]", "&q=" + quote(c["hostname_part"], safe="")),
                ("GET /events [policy_id]", "&policy_id=" + quote(c["policy_id"], safe="")),
                ("GET /events [hash]", "&hash=" + c["hash"])]

    async def poll(self, recorder: Recorder, start: float, end: float, scale: float):
        """The top bar every 15 s; the overview, the events, the incidents and the alerts every 60 s (all pages open)."""
        loop = asyncio.get_running_loop()
        filters = self.event_filters()
        opened = collections.Counter()

        async def every(period: float, offset: float, work):
            period /= scale
            at = start + offset * period
            while at < end:
                await asyncio.sleep(max(0.0, at - loop.time()))
                if loop.time() >= end:
                    break
                await work()
                at += period

        async def top_bar():
            await self.get(recorder, "GET /incidents [open, limit=1]", API + "/incidents?view=open&limit=1")
            await self.get(recorder, "GET /notifications", API + "/notifications")

        async def overview():
            # Every fifth refresh is the person opening the page again: a request that keeps the session alive.
            opened["overview"] += 1
            fresh = opened["overview"] % 5 == 1
            await self.get(recorder, "GET /reports/summary [days=7]", API + "/reports/summary?days=7", background=not fresh)
            await self.get(recorder, "GET /incidents [all, limit=5]", API + "/incidents?view=all&limit=5", background=not fresh)
            await self.get(recorder, "GET /incidents [open+critical, limit=1]", API + "/incidents?view=open&severity=critical&limit=1", background=not fresh)
            await self.get(recorder, "GET /incidents [unassigned, limit=1]", API + "/incidents?view=unassigned&limit=1", background=not fresh)
            await self.get(recorder, "GET /operations/alerts [active, limit=1]", API + "/operations/alerts?status=active&limit=1", background=not fresh)

        async def events():
            opened["events"] += 1
            route, extra = filters[(self.number + opened["events"]) % len(filters)]
            await self.get(recorder, route, API + "/events?offset=0&limit=50" + extra, background=opened["events"] % 5 != 1)

        async def incidents():
            opened["incidents"] += 1
            await self.get(recorder, "GET /incidents [open, limit=50]", API + "/incidents?view=open&offset=0&limit=50", background=opened["incidents"] % 5 != 1)

        async def alerts():
            opened["alerts"] += 1
            await self.get(recorder, "GET /operations/alerts [page]", API + "/operations/alerts?status=active&offset=0&limit=50", background=opened["alerts"] % 5 != 1)

        shift = (self.number * 0.37) % 1.0
        await asyncio.gather(every(15, shift, top_bar), every(60, shift, overview), every(60, (shift + 0.25) % 1, events),
                             every(60, (shift + 0.5) % 1, incidents), every(60, (shift + 0.75) % 1, alerts))

    async def close(self):
        await self.client.aclose()


PROBES = [("GET /reports/summary [days=7]", "/reports/summary?days=7"), ("GET /reports/summary [days=90]", "/reports/summary?days=90"),
          ("GET /incidents [open, limit=1]", "/incidents?view=open&limit=1"), ("GET /incidents [open, limit=50]", "/incidents?view=open&offset=0&limit=50"),
          ("GET /incidents [all, limit=5]", "/incidents?view=all&limit=5"), ("GET /notifications", "/notifications"),
          ("GET /operations/alerts [active, limit=1]", "/operations/alerts?status=active&limit=1"),
          ("GET /operations/alerts [page]", "/operations/alerts?status=active&offset=0&limit=50"), ("GET /endpoints", "/endpoints")]


# ---------------------------------------------------------------- the server under test


def free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


class Server:
    """A throwaway dlp-server: its own database, keys, administrator password and log in `workdir`."""

    def __init__(self, binary: str, workdir: Path, database: str, port: int, args):
        self.binary, self.workdir, self.port = str(Path(binary).resolve()), workdir.resolve(), port
        self.password = "Load-" + secrets.token_urlsafe(24)  # synthetic, never printed
        if database == "sqlite":
            database = "sqlite:///" + (workdir / "load.db").as_posix()
        self.database = database
        env = {k: v for k, v in os.environ.items() if not k.startswith("DLP_") and k not in ("DATABASE_URL", "REQUIRE_MFA", "MFA_ENCRYPTION_KEY")}
        env.update(DATABASE_URL=database, DLP_ADMIN_PASSWORD=self.password, DLP_KEY_FILE=str(workdir / "mfa.key"),
                   DLP_AUDIT_KEY_FILE=str(workdir / "audit.key"), DLP_EVIDENCE_KEY_FILE=str(workdir / "evidence.key"),
                   DLP_LISTEN=f"127.0.0.1:{port}", DLP_MFA="off", DLP_MONITOR_ENABLED="true" if args.monitor == "on" else "false",
                   # Behind the gateway of an installation every agent has its own address; the limit of registrations is per address.
                   DLP_TRUST_PROXY="true")
        if args.ready_policies == "off":
            env["DLP_DEFAULT_POLICIES"] = "off"
        if args.gomaxprocs:
            env["GOMAXPROCS"] = str(args.gomaxprocs)
        for item in args.server_env:
            key, _, value = item.partition("=")
            env[key] = value
        self.env = env
        self.process: subprocess.Popen | None = None
        self.version = ""

    @property
    def url(self) -> str:
        return f"http://127.0.0.1:{self.port}"

    def start(self) -> None:
        self.workdir.mkdir(parents=True, exist_ok=True)
        migrated = subprocess.run([self.binary, "migrate"], cwd=self.workdir, env=self.env, capture_output=True, timeout=600)
        if migrated.returncode != 0:
            raise RuntimeError("dlp-server migrate failed: " + migrated.stderr.decode(errors="replace")[-2000:])
        self.version = subprocess.run([self.binary, "version"], capture_output=True, timeout=60).stdout.decode().strip()
        self.log = open(self.workdir / "server.log", "ab")
        flags = subprocess.CREATE_NEW_PROCESS_GROUP if sys.platform == "win32" else 0
        self.process = subprocess.Popen([self.binary], cwd=self.workdir, env=self.env, stdout=self.log, stderr=subprocess.STDOUT, creationflags=flags)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                break
            try:
                if httpx.get(self.url + API + "/health", timeout=2, trust_env=False).status_code == 200:
                    return
            except httpx.HTTPError:
                pass
            time.sleep(0.2)
        self.stop()
        raise RuntimeError("dlp-server did not start; see " + str(self.workdir / "server.log"))

    def stop(self) -> None:
        if self.process and self.process.poll() is None:
            try:
                self.process.send_signal(signal.CTRL_BREAK_EVENT if sys.platform == "win32" else signal.SIGTERM)
                self.process.wait(30)
            except (subprocess.TimeoutExpired, OSError, ValueError):
                self.process.kill()
                self.process.wait(30)
        self.process = None
        if getattr(self, "log", None):
            self.log.close()
            self.log = None


def binary_digest(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


# ---------------------------------------------------------------- the run


class Run:
    def __init__(self, args):
        self.args = args
        self.report: dict = {"label": args.label, "started_at": iso(datetime.now(timezone.utc)), "phases": {}}
        self.agents: list[dict] = []
        self.policies: dict[str, str] = {}
        self.tokens: dict[str, list] = collections.defaultdict(list)  # department code -> [token, uses left]
        self.pool = None
        self.server: Server | None = None
        self.sampler: Sampler | None = None
        self.consoles: list[Console] = []

    # -- helpers

    def say(self, text: str) -> None:
        print(time.strftime("%H:%M:%S"), text, flush=True)

    def slices(self, items: list) -> list[list]:
        n = max(1, self.args.processes)
        return [items[i::n] for i in range(n) if items[i::n]]

    def in_workers(self, kind: str, configs: list[dict]) -> list[dict]:
        pending = [self.pool.apply_async(worker_entry, (kind, config)) for config in configs]
        return [item.get() for item in pending]

    async def in_workers_async(self, kind: str, configs: list[dict]) -> list[dict]:
        loop = asyncio.get_running_loop()
        pending = [self.pool.apply_async(worker_entry, (kind, config)) for config in configs]
        return [await loop.run_in_executor(None, item.get) for item in pending]

    # -- set-up

    async def setup(self, admin: httpx.AsyncClient) -> None:
        response = await admin.post(API + "/auth/login", json={"username": self.args.admin_user, "password": self.password})
        if response.status_code != 200:
            raise RuntimeError(f"administrator sign-in refused: HTTP {response.status_code} {response.text[:300]}")
        existing = await admin.get(API + "/policies")
        known = {p["name"]: p for p in existing.json()} if existing.status_code == 200 else {}
        published = []
        for policy in POLICIES:
            body = {k: v for k, v in policy.items() if k != "key"}
            current = known.get(policy["name"])
            if current is None:
                created = await admin.post(API + "/policies", json=body)
                if created.status_code not in (200, 201):
                    raise RuntimeError(f"policy {policy['name']}: HTTP {created.status_code} {created.text[:300]}")
                current = created.json()
            if current.get("status") != "active":
                answer = await admin.post(f"{API}/policies/{current['id']}/status", json={"status": "active"})
                if answer.status_code != 200:
                    self.say(f"policy «{policy['name']}» not published: HTTP {answer.status_code} {answer.text[:200]}")
                    continue
            self.policies[policy["key"]] = current["id"]
            published.append(policy["name"])
        self.report["policies"] = published

    async def token_for(self, admin: httpx.AsyncClient, code: str, name: str) -> str:
        tokens = self.tokens[code]
        if not tokens or tokens[-1][1] == 0:
            answer = await admin.post(API + "/enrollment-tokens", json={"department": name, "group": "Нагрузочный профиль", "max_uses": 1000, "valid_hours": 24})
            if answer.status_code != 200:
                raise RuntimeError(f"enrolment token refused: HTTP {answer.status_code} {answer.text[:300]}")
            tokens.append([answer.json()["token"], 1000])
        tokens[-1][1] -= 1
        return tokens[-1][0]

    async def enrol(self, admin: httpx.AsyncClient, total: int) -> dict:
        """Brings the number of registered synthetic agents to `total`."""
        start = len(self.agents)
        if total <= start:
            return {}
        specs = []
        for n in range(start, total):
            code, name = DEPARTMENTS[n % len(DEPARTMENTS)]
            login = f"{code.lower()}.u{n:05d}"
            rng = random.Random(f"agent:{n}")
            specs.append({"n": n, "hostname": f"KAZUTB-{code}-{n:05d}", "username": "KAZTBU\\" + login, "login": login, "department": name,
                          "department_code": code, "ip": f"10.{(n >> 16) & 255}.{(n >> 8) & 255}.{n & 255}",
                          "enrolment_token": await self.token_for(admin, code, name), "agent_key": secrets.token_urlsafe(32), "stick": stick(rng)})
        began = time.time()
        per = max(1, self.args.enrol_concurrency // max(1, self.args.processes))
        parts = await self.in_workers_async("enrol", [{"base": self.base, "specs": part, "concurrency": per} for part in self.slices(specs)])
        elapsed = time.time() - began
        merged = merge(parts)
        enrolled = [agent for part in parts for agent in part["agents"]]
        for agent in enrolled:
            agent["policies"] = self.policies
        self.agents.extend(sorted(enrolled, key=lambda a: a["n"]))
        stats = summarize(merged, elapsed)
        self.say(f"enrolled {len(enrolled)}/{len(specs)} agents in {elapsed:.1f} s ({len(enrolled) / max(elapsed, 1e-9):.0f}/s)")
        return {"agents_requested": len(specs), "agents_enrolled": len(enrolled), "seconds": round(elapsed, 1), "routes": stats}

    # -- phases

    async def phase(self, name: str, duration: float, with_console: bool = True) -> dict:
        args = self.args
        start = time.time() + 3.0
        configs = [{"base": self.base, "agents": part, "start": start, "duration": duration, "cycle": args.cycle, "events_per_day": args.events_per_day,
                    "work_hours": args.work_hours, "match_share": args.match_share, "policy_poll": args.policy_poll,
                    "connections": args.connections, "seed": args.seed} for part in self.slices(self.agents)]
        console_recorder = Recorder(origin=time.perf_counter() + (start - time.time()))
        loop = asyncio.get_running_loop()
        console_start = loop.time() + (start - time.time())
        self.say(f"phase {name}: {len(self.agents)} agents, {len(self.consoles) if with_console else 0} console users, {duration:.0f} s")
        pollers = [asyncio.create_task(c.poll(console_recorder, console_start, console_start + duration, args.console_scale))
                   for c in self.consoles] if with_console else []
        parts = await self.in_workers_async("agents", configs)
        if pollers:
            await asyncio.gather(*pollers)
        finished = time.time()
        merged = merge(parts + [console_recorder.export()])
        routes = summarize(merged, duration)
        counters = dict(merged["counters"])
        offered = len(self.agents) * args.events_per_day / (args.work_hours * 3600.0)
        result = {"agents": len(self.agents), "duration_s": duration, "routes": routes, "counters": counters,
                  "events_accepted_per_s": round(counters.get("events_accepted", 0) / duration, 1), "events_offered_per_s": round(offered, 1),
                  "generator_lag": [part.get("lag") for part in parts],
                  "resources": self.sampler.window(start, finished) if self.sampler else {},
                  "timeline_events_batch": timeline(merged, "POST /agents/events:batch")}
        intake = routes.get("POST /agents/events:batch", {})
        agent_routes = [r for k, r in routes.items() if k.startswith(("POST /agents", "GET /agents"))]
        requests = sum(r["requests"] for r in agent_routes)
        errors = sum(r["errors"] for r in agent_routes)
        result["intake_p95_s"] = round(intake.get("p95_ms", float("nan")) / 1000, 3) if intake else None
        result["agent_error_rate"] = round(errors / requests, 4) if requests else None
        self.print_routes(name, result)
        return result

    async def probe(self, console: Console) -> dict:
        """Each console request on its own, one after another, after the load: the cost of the query on this database."""
        recorder = Recorder(origin=time.perf_counter())
        routes = PROBES + [(route, "/events?offset=0&limit=50" + extra) for route, extra in console.event_filters()]
        began = time.time()
        for route, path in routes:
            for _ in range(self.args.probe_requests):
                await console.get(recorder, route, API + path, background=True)
        result = {"requests_per_route": self.args.probe_requests, "routes": summarize(merge([recorder.export()]), time.time() - began)}
        self.print_routes("probe (sequential, no other load)", result)
        return result

    async def prefill(self) -> dict:
        args = self.args
        batches = math.ceil(args.prefill_events / MAX_BATCH)
        per = max(1, args.prefill_concurrency // max(1, args.processes))
        began = time.time()
        shares = self.slices(self.agents)
        configs = [{"base": self.base, "agents": part, "batches": batches // len(shares) + (1 if i < batches % len(shares) else 0), "days": args.prefill_days,
                    "match_share": args.match_share, "concurrency": per, "seed": args.seed + i} for i, part in enumerate(shares)]
        self.say(f"prefill: {batches * MAX_BATCH} events of the last {args.prefill_days} days, {per * len(shares)} batches at a time")
        parts = await self.in_workers_async("prefill", configs)
        elapsed = time.time() - began
        merged = merge(parts)
        result = {"events_sent": batches * MAX_BATCH, "events_accepted": merged["counters"].get("events_accepted", 0), "seconds": round(elapsed, 1),
                  "events_per_s": round(merged["counters"].get("events_accepted", 0) / elapsed, 1), "routes": summarize(merged, elapsed),
                  "resources": self.sampler.window(began, time.time()) if self.sampler else {}}
        self.print_routes("prefill (saturated intake)", result)
        return result

    def print_routes(self, title: str, result: dict) -> None:
        print(f"\n== {title}")
        print(f"   {'route':48} {'n':>7} {'err':>5} {'rps':>7} {'p50':>8} {'p95':>8} {'p99':>8} {'max':>8}  (ms)")
        for route, r in result["routes"].items():
            print(f"   {route:48} {r['requests']:>7} {r['errors']:>5} {r['rps'] or 0:>7.1f} {r['p50_ms']:>8.1f} {r['p95_ms']:>8.1f} {r['p99_ms']:>8.1f} {r['max_ms'] or 0:>8.1f}")
        resources = result.get("resources") or {}
        for name in ("server", "database", "generator"):
            if name in resources:
                r = resources[name]
                print(f"   {name}: CPU {r['cpu_cores_avg']} cores avg, {r['cpu_cores_peak']} peak; RSS {r['rss_mb_peak']} MB peak, private {r['private_mb_peak']} MB peak")
        if "machine_cpu_percent" in resources:
            print(f"   whole machine: {resources['machine_cpu_percent']} % CPU ({resources['cpus']} logical)")
        if "intake_p95_s" in result:
            print(f"   events accepted {result['events_accepted_per_s']}/s (offered {result['events_offered_per_s']}/s); "
                  f"intake p95 {result['intake_p95_s']} s; agent error rate {result['agent_error_rate']}")
        print(flush=True)

    # -- whole run

    async def main(self) -> dict:
        args = self.args
        if args.binary:
            workdir = Path(args.workdir) if args.workdir else Path(tempfile.mkdtemp(prefix="dlp-load-"))
            self.server = Server(args.binary, workdir, args.database, args.port or free_port(), args)
            self.server.start()
            self.base, self.password = self.server.url, self.server.password
            watched = {"server": self.server.process.pid}
            self.report["server"] = {"binary": str(Path(args.binary).resolve()), "sha256": binary_digest(args.binary), "version": self.server.version,
                                     "database": "sqlite" if self.server.database.startswith("sqlite") else "postgresql",
                                     "workdir": str(workdir), "gomaxprocs": args.gomaxprocs, "monitor": args.monitor, "ready_policies": args.ready_policies}
        else:
            self.base = args.url.rstrip("/")
            self.password = os.environ.get(args.admin_password_env, "")
            if not self.password:
                raise SystemExit(f"set the administrator password in {args.admin_password_env}")
            watched = {}
            self.report["server"] = {"url": self.base}
        for item in args.sample_pid:
            name, _, pid = item.partition("=")
            watched[name] = int(pid)
        watched["generator"] = os.getpid()
        self.sampler = Sampler(watched)
        self.sampler.start()
        self.report["profile"] = {k: v for k, v in vars(args).items() if k not in ("compare",)}
        self.report["machine"] = {"platform": platform.platform(), "cpus": os.cpu_count(), "python": sys.version.split()[0]}
        self.pool = multiprocessing.get_context("spawn").Pool(max(1, args.processes))
        try:
            async with httpx.AsyncClient(base_url=self.base, timeout=60, trust_env=False) as admin:
                await self.setup(admin)
                self.report["phases"]["enrol"] = await self.enrol(admin, args.agents)
                context = {"username": self.agents[0]["username"], "hostname_part": self.agents[0]["hostname"][:-1],
                           "policy_id": self.policies.get("iin", ""), "hash": DOCS[7]["sha256"]}
                for n in range(args.console_users):
                    console = Console(self.base, args.admin_user, self.password, n, context)
                    await console.login()
                    self.consoles.append(console)
                if args.prefill_events > 0:
                    self.report["phases"]["prefill"] = await self.prefill()
                if args.duration > 0:
                    self.report["phases"]["steady"] = await self.phase("steady", args.duration)
                if args.probe_requests > 0 and self.consoles:
                    self.report["phases"]["probe"] = await self.probe(self.consoles[0])
                if args.ramp:
                    steps = []
                    agents = len(self.agents) * 2
                    while agents <= args.ramp_max_agents:
                        enrolment = await self.enrol(admin, agents)
                        step = await self.phase(f"ramp {agents}", args.ramp_step_seconds)
                        step["enrolment"] = enrolment
                        broke = []
                        if step["intake_p95_s"] is not None and step["intake_p95_s"] > args.p95_limit:
                            broke.append(f"intake p95 {step['intake_p95_s']} s > {args.p95_limit} s")
                        if step["agent_error_rate"] is not None and step["agent_error_rate"] > args.error_limit:
                            broke.append(f"agent errors {step['agent_error_rate'] * 100:.2f} % > {args.error_limit * 100:.1f} %")
                        step["verdict"] = "; ".join(broke) or "ok"
                        steps.append(step)
                        self.report["phases"]["ramp"] = steps
                        self.save()
                        if broke:
                            break
                        agents *= 2
                    last_ok = max((s["agents"] for s in steps if s["verdict"] == "ok"), default=len(self.agents) if not steps else None)
                    self.report["breaking_point"] = {"last_step_within_limits": last_ok, "first_step_over": next((s["agents"] for s in steps if s["verdict"] != "ok"), None),
                                                     "criteria": {"intake_p95_s": args.p95_limit, "agent_error_rate": args.error_limit}}
                for console in self.consoles:
                    await console.close()
                totals = {}
                answer = await admin.get(API + "/events?limit=1")
                if answer.status_code == 200:
                    totals["events"] = answer.json().get("total")
                answer = await admin.get(API + "/incidents?view=all&limit=1")
                if answer.status_code == 200:
                    body = answer.json()
                    totals["incidents"] = body.get("total") if isinstance(body, dict) else int(answer.headers.get("X-Total-Count", len(body)))
                self.report["totals_after"] = totals
        finally:
            self.sampler.stop()
            self.pool.terminate()
            self.pool.join()
            if self.server:
                self.server.stop()
                if self.server.database.startswith("sqlite"):
                    files = list(self.server.workdir.glob("load.db*"))
                    self.report.setdefault("totals_after", {})["sqlite_bytes"] = sum(f.stat().st_size for f in files)
                if not args.workdir and not args.keep:
                    shutil.rmtree(self.server.workdir, ignore_errors=True)
        steady = self.report["phases"].get("steady")
        if steady:
            self.report["targets"] = {"tz_agents": 500, "tz_intake_p95_s": 2.0, "agents": steady["agents"], "intake_p95_s": steady["intake_p95_s"],
                                      "intake_within_target": steady["intake_p95_s"] is not None and steady["intake_p95_s"] <= 2.0 and (steady["agent_error_rate"] or 0) <= 0.01}
        self.report["finished_at"] = iso(datetime.now(timezone.utc))
        self.save()
        return self.report

    def save(self) -> None:
        if self.args.out:
            Path(self.args.out).write_text(json.dumps(self.report, ensure_ascii=False, indent=1), encoding="utf-8")


def compare(paths: list[str]) -> None:
    reports = [json.loads(Path(p).read_text(encoding="utf-8")) for p in paths]
    for phase in ("prefill", "steady", "probe"):
        tables = [r["phases"].get(phase) for r in reports]
        if not all(tables):
            continue
        print(f"\n== {phase}: p95 ms (requests)   " + "   |   ".join(f"{r.get('label') or Path(p).stem}" for r, p in zip(reports, paths)))
        routes = sorted(set().union(*[t["routes"].keys() for t in tables]))
        for route in routes:
            cells = []
            for t in tables:
                r = t["routes"].get(route)
                cells.append(f"{r['p95_ms']:>9.1f} ({r['requests']:>6}, err {r['errors']})" if r else f"{'-':>9}")
            print(f"   {route:48} " + "   ".join(cells))
    for r, p in zip(reports, paths):
        ramp = r["phases"].get("ramp") or []
        if ramp:
            print(f"\n== ramp {r.get('label') or Path(p).stem}: " + ", ".join(f"{s['agents']}: p95 {s['intake_p95_s']} s, err {s['agent_error_rate']} ({s['verdict']})" for s in ramp))


def arguments(argv=None):
    parser = argparse.ArgumentParser(description="Load profile of dlp-server (TZ 2.1, acceptance test 15).", formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    target = parser.add_argument_group("server under test")
    target.add_argument("--url", help="address of a running server (instead of --binary)")
    target.add_argument("--binary", help="dlp-server program to start with a throwaway database")
    target.add_argument("--database", default="sqlite", help="'sqlite' (a file in --workdir) or the URL of an EMPTY database, e.g. postgresql+psycopg://user@host:port/name")
    target.add_argument("--workdir", help="folder of the throwaway server (kept); a temporary one otherwise (removed unless --keep)")
    target.add_argument("--keep", action="store_true", help="keep the temporary folder")
    target.add_argument("--port", type=int, default=0, help="port of the throwaway server (a free one by default)")
    target.add_argument("--gomaxprocs", type=int, default=0, help="limit the processors of the throwaway server (GOMAXPROCS)")
    target.add_argument("--monitor", choices=["on", "off"], default="on", help="the operational monitor of the server (DLP_MONITOR_ENABLED), on as in an installation")
    target.add_argument("--ready-policies", choices=["on", "off"], default="off", help="also the ready-made policies of a new installation")
    target.add_argument("--server-env", action="append", default=[], metavar="KEY=VALUE", help="more environment of the throwaway server")
    target.add_argument("--admin-user", default="admin")
    target.add_argument("--admin-password-env", default="DLP_LOAD_ADMIN_PASSWORD", help="variable with the administrator password (with --url)")
    target.add_argument("--sample-pid", action="append", default=[], metavar="NAME=PID", help="also sample this process and its children of the same program (e.g. database=<postmaster pid>)")
    load = parser.add_argument_group("profile")
    load.add_argument("--agents", type=int, default=500, help="agents of the steady phase (TZ section 10: 500 on one application server)")
    load.add_argument("--duration", type=float, default=480, help="seconds of the steady phase")
    load.add_argument("--cycle", type=float, default=60, help="seconds between the exchanges of an agent (DLP_POLL_SECONDS of the agent)")
    load.add_argument("--events-per-day", type=float, default=2000, help="events of one workstation a day (TZ section 8.2)")
    load.add_argument("--work-hours", type=float, default=8, help="hours over which the events of a day happen (8: the working day carries the whole flow)")
    load.add_argument("--match-share", type=float, default=0.03, help="share of the events that match a policy")
    load.add_argument("--no-policy-poll", dest="policy_poll", action="store_false", help="leave out GET /agents/policy of every cycle")
    load.add_argument("--console-users", type=int, default=4, help="console sessions, each with every refreshing page open")
    load.add_argument("--console-scale", type=float, default=1.0, help="multiplies the refresh rate of the console")
    load.add_argument("--prefill-events", type=int, default=0, help="events of the past days to send first, as fast as possible")
    load.add_argument("--prefill-days", type=float, default=7)
    load.add_argument("--prefill-concurrency", type=int, default=8)
    load.add_argument("--probe-requests", type=int, default=10, help="sequential requests per console route after the steady phase (0: none)")
    stress = parser.add_argument_group("stress ramp")
    stress.add_argument("--ramp", action="store_true", help="after the steady phase double the agents until a limit is passed")
    stress.add_argument("--ramp-step-seconds", type=float, default=120)
    stress.add_argument("--ramp-max-agents", type=int, default=32000)
    stress.add_argument("--p95-limit", type=float, default=2.0, help="seconds: p95 of POST /agents/events:batch that ends the ramp")
    stress.add_argument("--error-limit", type=float, default=0.01, help="share of failed agent requests that ends the ramp")
    runner = parser.add_argument_group("load generator")
    runner.add_argument("--processes", type=int, default=2, help="processes that run the agents (one core each at most)")
    runner.add_argument("--connections", type=int, default=200, help="keep-alive connections per process, like the upstream pool of a gateway")
    runner.add_argument("--enrol-concurrency", type=int, default=16)
    runner.add_argument("--seed", type=int, default=20261123)
    runner.add_argument("--label", default="")
    runner.add_argument("--out", help="write the report (JSON) here")
    parser.add_argument("--compare", nargs="+", metavar="REPORT", help="print reports side by side and exit")
    args = parser.parse_args(argv)
    if not args.compare and bool(args.url) == bool(args.binary):
        parser.error("give either --url or --binary")
    return args


def main(argv=None) -> int:
    args = arguments(argv)
    if args.compare:
        compare(args.compare)
        return 0
    report = asyncio.run(Run(args).main())
    steady = report.get("targets")
    if steady:
        print(f"steady phase: {steady['agents']} agents, intake p95 {steady['intake_p95_s']} s — "
              + ("within" if steady["intake_within_target"] else "OUTSIDE") + " the target of TZ section 10 (p95 <= 2 s)")
    if report.get("breaking_point"):
        print("ramp:", report["breaking_point"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
