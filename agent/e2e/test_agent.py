"""What the agent does on a computer, seen from the console of the officer (ТЗ 2.1: AG-01…AG-06, AR-02, US-05,
CI-01…CI-08, WB-03, MS-01, MS-03, SP-01, SP-04, AG-08, DS-01, acceptance tests 1, 3, 4, 6)."""

import base64
import json
import os
import shutil
import socket
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import quote

import httpx
import pytest
from sqlalchemy import text

from app.database import Session
from conftest import DEPARTMENT, TLS, harness, wait_for

IIN = "900515300018"
EXTENSION = {"Origin": "chrome-extension://e2e"}


def delivered(agent, policy, timeout=60):
    """Waits until the agent has confirmed the version of a policy to the server (PL-08)."""
    def confirmed():
        state = (agent.console.endpoint(agent.endpoint_id) or {}).get("policy_state") or {}
        return state.get(policy["id"], {}).get("version") == policy["version"] and state[policy["id"]]
    try:
        return wait_for(confirmed, timeout, what=f"the agent to confirm the policy «{policy['name']}»")
    except AssertionError as problem:
        raise AssertionError(f"{problem}\n{agent.output()}") from None


def classifiers(event):
    return {item["id"]: item["count"] for item in event["details"].get("classifications", [])}


def test_the_agent_registers_once_and_says_what_it_can_do(agent, console):
    endpoint = wait_for(lambda: (lambda e: e if e and e["capabilities"] else None)(console.endpoint(agent.endpoint_id)), what="the first heartbeat")
    assert endpoint["agent_version"].startswith("0.9."), endpoint
    assert endpoint["status"] == "active", endpoint
    assert endpoint["department"] == DEPARTMENT
    for capability in ("file.audit", "file.classification", "removable.write.audit", "file.quarantine", "discovery.scan", "selfprotect",
                       "app.control", "intercept.standard"):
        assert capability in endpoint["capabilities"], (capability, endpoint["capabilities"])
    # The first heartbeat measures the agent volume even before a quarantine folder exists.
    with Session() as db:
        capacity = db.execute(text("SELECT used_bytes, quota_bytes, disk_free_bytes, disk_reserve_bytes "
                                   "FROM endpoint_quarantine_storage WHERE endpoint_id=:id"), {"id": agent.endpoint_id}).one()
    assert (capacity.used_bytes, capacity.quota_bytes, capacity.disk_reserve_bytes) == (0, 4 * 1024**3, 64 * 1024**2)
    assert capacity.disk_free_bytes >= 0
    # The registration is kept under the protection of the computer; the token it came with is of no use any more.
    assert (agent.data / "identity.bin").exists() and not (agent.data / "pending-enrollment.bin").exists()
    assert b"agent_token" not in (agent.data / "identity.bin").read_bytes()
    # A restart keeps the same registration and asks for no token.
    agent.stop()
    before = len(console.http.get("/api/v1/endpoints").json())
    agent.start()
    time.sleep(8)
    assert agent.alive(), agent.output()
    assert len(console.http.get("/api/v1/endpoints").json()) == before


def test_a_file_with_personal_data_in_a_watched_folder_is_found_and_its_text_stays_on_the_computer(agent, console):
    policy = console.policy(name="ИИН в документах " + os.urandom(2).hex())
    delivered(agent, policy)
    (agent.documents / "ведомость.txt").write_text(f"Студент Иванов И. И., ИИН {IIN}, отчислен приказом № 17.", encoding="utf-8")
    event = agent.wait_event("file.inspected", lambda e: e["details"].get("path", "").endswith("ведомость.txt") and classifiers(e).get("kz_iin"))
    assert event["details"]["inspection_status"] == "inspected"
    assert policy["id"] in [match["id"] for match in event["matches"]], event
    assert "text" not in event["details"] and IIN not in json.dumps(event, ensure_ascii=False)
    wait_for(lambda: [i for i in console.incidents(agent.endpoint_id) if i["policy_id"] == policy["id"]], what="the incident of the policy")
    console.retire(policy)


def test_a_file_with_personal_data_is_taken_off_the_flash_drive_and_a_clean_one_stays(agent, console):
    policy = console.policy(name="ИИН на носителях " + os.urandom(2).hex(), mode="block", location="removable", severity="high")
    receipt = delivered(agent, policy)
    assert receipt["status"] == "quarantine", receipt
    secret, clean = agent.stick / "список.txt", agent.stick / "расписание.txt"
    clean.write_text("Расписание занятий на осенний семестр.", encoding="utf-8")
    secret.write_text(f"Петров П. П. — ИИН {IIN}", encoding="utf-8")
    event = agent.wait_event("file.inspected", lambda e: e["details"].get("path", "").endswith("список.txt") and e["details"].get("enforcement_status") == "quarantined")
    assert event["outcome"] == "blocked", event
    assert event["details"]["serial"] == agent.serial and event["details"].get("quarantine_id") and len(event["details"].get("sha256", "")) == 64
    assert not secret.exists(), "the file is still on the medium"
    assert clean.exists()
    assert any((agent.data / "quarantine").iterdir())
    agent.wait_event("file.removable_write", lambda e: e["details"].get("path", "").endswith("расписание.txt"))
    console.retire(policy)


def test_unavailable_recording_storage_does_not_stop_endpoint_protection(agent_factory, console):
    agent = agent_factory()
    broken = agent.data / "watch"
    broken.write_bytes(b"a file in place of the recording directory")
    agent.enroll()
    policy = console.policy(name="Protection during recording failure " + os.urandom(2).hex(),
                            mode="block", location="removable", severity="high")
    delivered(agent, policy)
    secret = agent.stick / "test-recording-spool.txt"
    secret.write_text(f"ИИН {IIN}", encoding="utf-8")
    agent.wait_event("agent.capability_error", lambda e: e["details"].get("reason") == "recording_spool_unavailable")
    agent.wait_event("file.inspected", lambda e: e["details"].get("enforcement_status") == "quarantined")
    assert agent.alive() and not secret.exists(), agent.output()
    broken.unlink()
    wait_for(lambda: (broken / "spool").is_dir(), what="the agent to recover its recording storage")
    console.retire(policy)


def test_the_officer_gives_a_quarantined_file_back_and_the_rule_does_not_take_it_again(agent, console):
    policy = console.policy(name="ИИН на носителях " + os.urandom(2).hex(), mode="block", location="removable", severity="high")
    assert delivered(agent, policy)["status"] == "quarantine"
    wait_for(lambda: "file.quarantine.release" in (console.endpoint(agent.endpoint_id) or {}).get("capabilities", []), what="the agent to say it can give files back")
    secret, text = agent.stick / "ведомость.txt", f"Сидоров С. С. — ИИН {IIN}"
    secret.write_text(text, encoding="utf-8")
    event = agent.wait_event("file.inspected", lambda e: e["details"].get("path", "").endswith("ведомость.txt") and e["details"].get("enforcement_status") == "quarantined")
    kept = event["details"]["quarantine_id"]
    assert not secret.exists()
    stored = (agent.data / "quarantine" / f"{kept}.bin").read_bytes()
    assert stored and text.encode("utf-8") not in stored and IIN.encode("ascii") not in stored

    def listed(view="kept"):
        items = console.http.get("/api/v1/quarantine", params={"endpoint_id": agent.endpoint_id, "view": view}).json()["items"]
        return next((item for item in items if item["id"] == kept), None)

    # The officer sees the file in the list of the quarantine and decides, with a reason, that it may be on the medium.
    item = wait_for(listed, what="the file in the list of the quarantine")
    assert item["can_release"] and item["path"].endswith("ведомость.txt") and item["policies"] == policy["name"], item
    r = console.http.post(f"/api/v1/quarantine/{kept}/release", json={"reason": "Ложное срабатывание: учебный пример"})
    assert r.status_code == 200, r.text
    released = agent.wait_event("file.quarantine_released", lambda e: e["details"].get("quarantine_id") == kept)
    assert released["details"]["enforcement_status"] == "restored", released
    assert secret.read_text(encoding="utf-8") == text, "the file is back as it was taken"
    assert not list((agent.data / "quarantine").glob(kept + ".*")), "nothing of it stays in quarantine"
    wait_for(lambda: (listed("all") or {}).get("state") == "released", what="the list to say the file is back")
    # The rule is still in force: what was given back stays on the medium, what the person writes now is taken.
    other = agent.stick / "ещё один.txt"
    other.write_text(f"ИИН {IIN}", encoding="utf-8")
    agent.wait_event("file.inspected", lambda e: e["details"].get("path", "").endswith("ещё один.txt") and e["details"].get("enforcement_status") == "quarantined")
    assert secret.exists() and not other.exists()
    # The decision is carried out once: the agent reported it once.
    assert len([e for e in agent.events("file.quarantine_released") if e["details"].get("quarantine_id") == kept]) == 1
    console.retire(policy)


def test_many_files_written_to_the_flash_drive_within_minutes_are_stopped_as_a_mass_export(agent, console):
    """Mass export (owner, 30.11.2026: «массовая выгрузка … кто сделал … данные не должны уйти»): as many files as the rule
    says within its minutes on a medium are taken back off it — those written before the last one too —, the medium stays
    closed for the person, and the server opens an incident of that person. No rule on files is needed for it."""
    rule = console.http.get("/api/v1/settings/bulk-export").json()
    try:
        r = console.http.put("/api/v1/settings/bulk-export", json=rule | {"enabled": True, "files": 5, "minutes": 10, "action": "block", "channels": ["usb"]})
        assert r.status_code == 200, r.text
        wait_for(lambda: "bulk.export" in (console.endpoint(agent.endpoint_id) or {}).get("capabilities", []), what="the agent to say it counts mass exports")
        # The rule travels with the policies: a few exchanges (every 5 seconds here) and the agent has it.
        time.sleep(12)
        for n in range(4):
            (agent.stick / f"выгрузка-{n}.txt").write_text(f"Часть отчёта № {n}", encoding="utf-8")
        time.sleep(6)
        assert len(list(agent.stick.iterdir())) == 4, "files below the limit must stay on the medium"
        (agent.stick / "выгрузка-4.txt").write_text("Последняя часть отчёта", encoding="utf-8")
        export = agent.wait_event("bulk.export")
        assert export["outcome"] == "blocked", export
        details = export["details"]
        assert (details["channel"], details["files"], details["taken_back"], details["serial"]) == ("usb", 5, 5, agent.serial), details
        assert sorted(details["names"]) == [f"выгрузка-{n}.txt" for n in range(5)], details
        wait_for(lambda: not list(agent.stick.iterdir()), what="the files of the export taken off the medium")
        # Closed for the person: the next file does not stay either.
        late = agent.stick / "ещё.txt"
        late.write_text("Ещё одна часть", encoding="utf-8")
        agent.wait_event("file.removable_write", lambda e: e["details"].get("path", "").endswith("ещё.txt") and e["details"].get("enforcement_status") == "quarantined")
        assert not late.exists()
        # The incident names the person who did it; the files are in the quarantine under the name of the rule.
        incident = wait_for(lambda: next((i for i in console.incidents(agent.endpoint_id) if i["title"].startswith("Массовая выгрузка")), None), what="the incident of the mass export")
        assert incident["title"] == "Массовая выгрузка на съёмный носитель: 5 файлов за 10 мин", incident
        assert incident["severity"] == rule["severity"] and incident["username"], incident
        kept = wait_for(lambda: (lambda items: items if len(items) == 6 else None)(
            [i for i in console.http.get("/api/v1/quarantine", params={"endpoint_id": agent.endpoint_id}).json()["items"] if i["policies"] == "Массовая выгрузка"]),
            what="the six files in the list of the quarantine")
        assert {Path(i["path"]).name for i in kept} == {f"выгрузка-{n}.txt" for n in range(5)} | {"ещё.txt"}
    finally:
        console.http.put("/api/v1/settings/bulk-export", json=rule)


def test_a_file_written_into_a_cloud_folder_is_taken_by_a_rule_for_such_folders_and_given_back(agent, console):
    """A file written into a folder a client of cloud storage synchronises leaves the computer without a browser and
    without a medium. The agent looks for such folders only while a rule about them is in force."""
    policy = console.policy(name="ИИН в облачных папках " + os.urandom(2).hex(), mode="block", location="cloud", severity="high")
    assert delivered(agent, policy)["status"] == "quarantine"
    found = agent.wait_event("agent.cloud_folders", lambda e: e["details"].get("count") == 1, timeout=90)
    assert found["details"]["folders"] == [{"path": str(agent.cloud), "provider": "onedrive"}], found
    secret, clean, text = agent.cloud / "ведомость.txt", agent.cloud / "план.txt", f"Ахметов А. А. — ИИН {IIN}"
    clean.write_text("План работы кафедры на семестр.", encoding="utf-8")
    secret.write_text(text, encoding="utf-8")
    event = agent.wait_event("file.inspected", lambda e: e["details"].get("path", "").endswith("ведомость.txt") and e["details"].get("cloud_sync")
                             and e["details"].get("enforcement_status") == "quarantined")
    assert event["outcome"] == "blocked", event
    assert event["details"]["cloud_provider"] == "onedrive" and event["details"]["enforcement_mechanism"] == "agent.cloud.quarantine", event["details"]
    assert not secret.exists(), "the file is still in the cloud folder"
    assert clean.exists()
    noted = agent.wait_event("file.cloud_write", lambda e: e["details"].get("path", "").endswith("план.txt"))
    assert noted["details"]["cloud_sync"] is True and policy["id"] not in [match["id"] for match in noted["matches"]], noted
    # The folder is no folder chosen at installation: its files are never reported as operations in a watched folder.
    assert not [e for e in agent.events("file.created") + agent.events("file.modified") if str(agent.cloud) in e["details"].get("path", "")]

    # The officer gives the file back; the watch of the folder does not make the agent take it again.
    kept = event["details"]["quarantine_id"]
    stored = (agent.data / "quarantine" / f"{kept}.bin").read_bytes()
    assert stored and text.encode("utf-8") not in stored and IIN.encode("ascii") not in stored
    r = console.http.post(f"/api/v1/quarantine/{kept}/release", json={"reason": "Согласовано: рабочая папка подразделения"})
    assert r.status_code == 200, r.text
    released = agent.wait_event("file.quarantine_released", lambda e: e["details"].get("quarantine_id") == kept)
    assert released["details"]["enforcement_status"] == "restored" and released["details"].get("cloud_sync") is True, released
    time.sleep(6)
    about = [(e["event_type"], e["details"].get("enforcement_status", ""), e["details"].get("reason", "")) for e in agent.events() if "ведомость" in e["details"].get("path", "")]
    assert secret.exists(), f"taken again: {about}\n{agent.output()}"
    assert secret.read_text(encoding="utf-8") == text
    console.retire(policy)


def gate(agent, path, **request):
    return httpx.post(f"http://127.0.0.1:{agent.gate_port}{path}", timeout=60, **request)


def test_the_browser_gate_answers_extensions_only_and_refuses_what_a_policy_forbids(agent, console):
    policy = console.policy(name="ИИН в браузере " + os.urandom(2).hex(), channel="web", mode="block", severity="high")
    delivered(agent, policy)
    assert gate(agent, "/v1/hello", json={}).status_code == 403  # a web page cannot give itself the Origin of an extension
    hello = gate(agent, "/v1/hello", headers=EXTENSION, json={})
    assert hello.status_code == 200 and hello.json()["inspect"] is True and hello.json()["letters"] is True, hello.text
    headers = EXTENSION | {"X-DLP-Name": quote("список группы.txt"), "X-DLP-Site": "web.telegram.org", "X-DLP-How": "drop"}
    refused = gate(agent, "/v1/inspect", headers=headers, content=f"Сидоров С. С., ИИН {IIN}".encode()).json()
    assert refused["allowed"] is False and policy["name"] in refused["message"], refused
    passed = gate(agent, "/v1/inspect", headers=headers | {"X-DLP-Name": quote("меню.txt")}, content="Меню столовой на неделю".encode()).json()
    assert passed["allowed"] is True, passed
    blocked = agent.wait_event("web.upload", lambda e: e["details"].get("domain") == "web.telegram.org" and e["details"].get("enforcement_status") == "blocked")
    assert classifiers(blocked).get("kz_iin") and IIN not in json.dumps(blocked, ensure_ascii=False)
    # A letter of web mail is decided by its text and its recipients; the text is never kept.
    letter = {"subject": "Список", "text": f"Во вложении нет, но ИИН {IIN}", "html_text": "", "quoted_text": "", "site": "mail.kaztbu.edu.kz",
              "recipients": ["someone@gmail.com"]}
    outside = gate(agent, "/v1/message", headers=EXTENSION, json=letter).json()
    assert outside["allowed"] is False, outside
    harmless = gate(agent, "/v1/message", headers=EXTENSION, json=letter | {"text": "Добрый день, встреча в 15:00."}).json()
    assert harmless["allowed"] is True, harmless
    message = agent.wait_event("web.message")
    assert IIN not in json.dumps(message, ensure_ascii=False) and "text" not in message["details"]
    assert not any((agent.data / "browser").iterdir()), "a file handed to the gate was left on the disk"
    # The server learns that the extension greeted the agent.
    wait_for(lambda: "web.upload" in (console.endpoint(agent.endpoint_id) or {}).get("capabilities", []), what="the capability web.upload")
    console.retire(policy)


def incident_titles(console, agent):
    return [incident["title"] for incident in console.incidents(agent.endpoint_id)]


def test_local_stop_and_unlock_are_denied_and_reported(agent, console):
    retired_password = "Пароль-Удаления-" + os.urandom(3).hex()
    denied = agent.run("--unlock", retired_password)
    assert denied.returncode == 1 and b"DENIED" in denied.stderr, denied
    wait_for(lambda: "Самозащита агента: попытка открыть самозащиту" in incident_titles(console, agent), 60,
             what="the incident about a local unlock attempt")
    refused = agent.run("--stop", retired_password)
    assert refused.returncode == 1 and agent.alive(), refused
    wait_for(lambda: "Самозащита агента: попытка удалить агент без разрешения ИБ" in incident_titles(console, agent), 60,
             what="the incident about the unapproved removal")
    event = agent.wait_event("agent.tamper.uninstall_denied")
    assert event["severity"] == "high" and retired_password not in json.dumps(event, ensure_ascii=False)
    assert "selfprotect.console_uninstall" not in console.endpoint(agent.endpoint_id)["capabilities"]


class Link:
    """A connection between the agent and the server that the test can cut and restore."""

    def __init__(self, target_port):
        self.target_port = target_port
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen(50)
        self.port = self.listener.getsockname()[1]
        self.up = True
        self.open = []
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while True:
            try:
                client, _ = self.listener.accept()
            except OSError:
                return
            if not self.up:
                client.close()
                continue
            try:
                server = socket.create_connection(("127.0.0.1", self.target_port), timeout=10)
            except OSError:
                client.close()
                continue
            self.open += [client, server]
            for source, sink in ((client, server), (server, client)):
                threading.Thread(target=self._pump, args=(source, sink), daemon=True).start()

    @staticmethod
    def _pump(source, sink):
        try:
            while data := source.recv(65536):
                sink.sendall(data)
        except OSError:
            pass
        for end in (source, sink):
            try:
                end.close()
            except OSError:
                pass

    def cut(self):
        self.up = False
        for end in self.open:
            try:
                end.close()
            except OSError:
                pass
        self.open = []

    def restore(self):
        self.up = True


def test_without_the_server_the_agent_goes_on_blocking_and_delivers_everything_once_afterwards(agent_factory, console):
    link = Link(int(harness.start().rsplit(":", 1)[1]))
    agent = agent_factory(DLP_SERVER_URL=f"http://127.0.0.1:{link.port}").enroll()
    policy = console.policy(name="ИИН на носителях без связи " + os.urandom(2).hex(), mode="block", location="removable", severity="high")
    delivered(agent, policy)
    link.cut()
    time.sleep(6)
    secret = agent.stick / "без связи.txt"
    secret.write_text(f"ИИН {IIN}", encoding="utf-8")
    wait_for(lambda: not secret.exists(), 40, what="the file to be taken off the medium without the server")
    assert not [e for e in agent.events("file.inspected") if e["details"].get("path", "").endswith("без связи.txt")]
    assert agent.alive(), agent.output()
    # The agent survives a restart without the server too: the cached policy still applies.
    agent.stop()
    agent.start()
    second = agent.stick / "после перезапуска.txt"
    time.sleep(5)
    second.write_text(f"ИИН {IIN}", encoding="utf-8")
    wait_for(lambda: not second.exists(), 40, what="the cached policy to apply after a restart without the server")
    link.restore()
    for name in ("без связи.txt", "после перезапуска.txt"):
        agent.wait_event("file.inspected", lambda e, name=name: e["details"].get("path", "").endswith(name) and e["details"].get("enforcement_status") == "quarantined", 90)
    time.sleep(8)  # two more exchanges: nothing may arrive twice
    for name in ("без связи.txt", "после перезапуска.txt"):
        assert len([e for e in agent.events("file.inspected") if e["details"].get("path", "").endswith(name)]) == 1
    console.retire(policy)


def test_a_revoked_agent_keeps_blocking_until_its_removal_is_ordered(agent, console):
    policy = console.policy(name="ИИН на носителях после отзыва " + os.urandom(2).hex(), mode="block", location="removable", severity="high")
    delivered(agent, policy)
    # The token of the registration is not kept on a computer: without it a revoked agent cannot register anew.
    agent.stop()
    agent.start()
    revoked = console.http.post(f"/api/v1/endpoints/{agent.endpoint_id}/unregister", json={"reason": "Сквозная проверка удаления"})
    assert revoked.status_code == 200, revoked.text
    wait_for(lambda: console.endpoint(agent.endpoint_id)["agent_contact_state"] == "rejected", what="the server to refuse the revoked agent")
    held = agent.stick / "после отзыва.txt"
    held.write_text(f"ИИН {IIN}", encoding="utf-8")
    wait_for(lambda: not held.exists(), 40, what="the last rules to apply after the revocation")

    # One order for a computer that is out of the register: the agent learns of it and drops its rules at once.
    confirmed = console.http.post("/api/v1/auth/confirm", json={"password": os.environ["DLP_ADMIN_PASSWORD"]})
    assert confirmed.status_code == 200, confirmed.text
    ordered = console.http.post(f"/api/v1/endpoints/{agent.endpoint_id}/allow-uninstall", json={})
    assert ordered.status_code == 200, ordered.text
    contact = lambda: console.endpoint(agent.endpoint_id)["agent_last_contact_at"] or ""
    before = contact()
    first = wait_for(lambda: contact() > before and contact(), 90, what="the revoked agent to be admitted for its removal")
    wait_for(lambda: contact() > first, 30, what="one more exchange")
    free = agent.stick / "после команды.txt"
    free.write_text(f"ИИН {IIN}", encoding="utf-8")
    time.sleep(12)
    assert free.exists(), agent.output()
    # Not installed from the MSI, this agent cannot remove itself, and the console says so.
    endpoint = console.endpoint(agent.endpoint_id)
    assert (endpoint["registered"], endpoint["removal_state"]) == (False, "unsupported"), endpoint
    assert agent.alive(), agent.output()
    console.retire(policy)


def test_a_program_forbidden_by_a_policy_is_closed(agent, console):
    probe = agent.base / "dlp-e2e-probe.exe"
    shutil.copyfile(Path(os.environ["WINDIR"]) / "System32" / "PING.EXE", probe)
    policy = console.policy(name="Запрет программы " + os.urandom(2).hex(), channel="app", condition="application", value="dlp-e2e-probe.exe",
                            mode="block", severity="high", inspect_content=False)
    delivered(agent, policy)
    running = subprocess.Popen([str(probe), "-n", "120", "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        wait_for(lambda: running.poll() is not None, 30, what="the forbidden program to be closed")
    finally:
        if running.poll() is None:
            running.kill()
    event = agent.wait_event("app.launch_blocked", lambda e: e["details"].get("program", "").lower() == "dlp-e2e-probe.exe")
    assert event["details"]["enforcement_status"] == "terminated" and event["outcome"] == "blocked", event
    assert policy["id"] in [match["id"] for match in event["matches"]], event
    console.retire(policy)
    # Withdrawn, the rule no longer applies.
    time.sleep(12)
    again = subprocess.Popen([str(probe), "-n", "8", "127.0.0.1"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(5)
    still_running = again.poll() is None
    again.kill()
    assert still_running, "the program was closed after the policy was withdrawn"


def test_rows_of_an_export_of_exact_data_are_found_by_their_hashes(agent, console):
    from test_content_sets import keyed

    key = base64.b64decode(console.http.get("/api/v1/content-sets/edm-key").json()["key"])
    created = console.http.post("/api/v1/content-sets/edm", json={
        "name": "Студенты " + os.urandom(3).hex(), "columns": [{"name": "ИИН", "type": "iin"}, {"name": "Фамилия", "type": "text"}], "minimum_fields": 2,
        "rows": [[keyed(key, "iin", IIN), keyed(key, "text", "Иванов")]]})
    assert created.status_code == 201, created.text
    export = created.json()
    policy = console.policy(name="Выгрузка студентов " + os.urandom(2).hex(), condition="edm", value=export["id"], mode="audit", location="any")
    delivered(agent, policy)
    wait_for(lambda: (agent.data / "content-sets.bin").exists(), 40, what="the agent to fetch the reference sets")
    (agent.documents / "приказ.txt").write_text(f"Отчислить: Иванов, ИИН {IIN}. Петрова — оставить.", encoding="utf-8")
    event = agent.wait_event("file.inspected", lambda e: e["details"].get("path", "").endswith("приказ.txt"))
    assert classifiers(event).get("edm:" + export["id"]) == 1, event
    assert policy["id"] in [match["id"] for match in event["matches"]], event
    console.retire(policy)
    console.http.post(f"/api/v1/content-sets/{export['id']}/archive")


def test_protected_data_at_rest_are_found_with_their_owner(agent_factory, console):
    department = "Кафедра " + os.urandom(3).hex()
    agent = agent_factory()
    agent.start(console.token(department=department))
    agent.endpoint_id = wait_for(lambda: (console.endpoint(agent.hostname) or {}).get("id"), what="the agent in the registry")
    archive = agent.base / "archive"
    (archive / "node_modules").mkdir(parents=True)
    (archive / "личные дела.txt").write_text(f"Иванов И. И., ИИН {IIN}", encoding="utf-8")
    (archive / "node_modules" / "skip.txt").write_text(f"ИИН {IIN}", encoding="utf-8")
    (archive / "план.txt").write_text("План работы кафедры", encoding="utf-8")
    created = console.http.post("/api/v1/discovery/tasks", json={"name": "Архив кафедры " + os.urandom(2).hex(), "scope": {"department": department},
                                                               "paths": [str(archive)], "idle_minutes": 0})
    assert created.status_code == 201, created.text
    task = created.json()
    assert console.http.post(f"/api/v1/discovery/tasks/{task['id']}/run-now").status_code == 200

    def report():
        found = console.http.get(f"/api/v1/discovery/findings?task_id={task['id']}").json()
        return found if found["total"] else None
    try:
        found = wait_for(report, 120, what="the findings of the search")
    except AssertionError as problem:
        raise AssertionError(f"{problem}\n{agent.output()}") from None
    assert found["total"] == 1, found
    finding = found["items"][0]
    assert finding["path"].endswith("личные дела.txt") and finding["owner"], finding
    assert {c["id"] for c in finding["classifications"]} == {"kz_iin"}, finding


def test_the_officer_watches_the_screen_live_and_records_it(agent, console):
    """«Контроль»: the officer puts the computer under control, watches its screen and records it. The live
    channel of the agent is a connection of its own: it must carry the token of the registration too."""
    # A recording keeps the pictures that differ from the one before. Behind the lock screen of Windows nothing on
    # the screen changes, so there is nothing to record: the scenario needs somebody signed in at this computer.
    listed = subprocess.run(["tasklist", "/FI", "IMAGENAME eq LogonUI.exe", "/NH"], capture_output=True, text=True, check=False).stdout
    if "LogonUI.exe" in listed:
        pytest.skip("the lock screen of Windows is shown: the screen does not change, a recording has nothing to keep")
    reason = "Сквозная проверка трансляции и записи экрана"
    wait_for(lambda: "live.screen" in ((console.endpoint(agent.endpoint_id) or {}).get("capabilities") or []), what="the capability live.screen")
    assert console.http.put(f"/api/v1/control/endpoints/{agent.endpoint_id}", json={"reason": reason}).status_code == 200

    def row():
        listed = console.http.get("/api/v1/control").json()
        return next((item for item in listed["endpoints"] if item["id"] == agent.endpoint_id), None)
    try:
        wait_for(lambda: (row() or {}).get("agent_ready"), 30, what="the live channel of the agent")
    except AssertionError as problem:
        raise AssertionError(f"{problem}\n{agent.output()}") from None
    started = console.http.post(f"/api/v1/control/endpoints/{agent.endpoint_id}/view", json={"reason": reason})
    assert started.status_code == 201, started.text
    view = started.json()["view_id"]
    try:
        seen = {"seq": 0, "states": []}

        def picture():
            frame = console.http.get(f"/api/v1/control/views/{view}/frame?after={seen['seq']}", timeout=30).json()
            seen["seq"] = frame.get("seq", seen["seq"])
            seen["states"].append(frame.get("state"))
            return frame if frame.get("state") == "streaming" and frame.get("image") else None
        try:
            frame = wait_for(picture, 40, pause=0, what="a live picture of the screen")
        except AssertionError as problem:
            raise AssertionError(f"{problem}\nstates shown: {seen['states'][-10:]}\n{agent.output()}") from None
        assert base64.b64decode(frame["image"])[:3] == b"\xff\xd8\xff" and frame["width"] > 0 and frame["height"] > 0, {k: v for k, v in frame.items() if k != "image"}

        recording = console.http.post(f"/api/v1/control/views/{view}/recording")
        assert recording.status_code == 201, recording.text
        recording = recording.json()["recording_id"]

        def kept():
            listed = console.http.get("/api/v1/control/recordings", params={"endpoint_id": agent.endpoint_id}).json()["items"]
            item = next((item for item in listed if item["id"] == recording), None)
            return item if item and item["frames"] >= 2 else None
        # The viewer keeps asking for pictures meanwhile, as the console does: a viewing nobody polls ends.
        deadline = time.monotonic() + 40
        item = None
        while time.monotonic() < deadline and not item:
            picture()
            item = kept()
        assert item, f"the recording kept no pictures\n{agent.output()}"
        stopped = console.http.delete(f"/api/v1/control/views/{view}/recording")
        assert stopped.status_code == 200, stopped.text
        detail = console.http.get(f"/api/v1/control/recordings/{recording}").json()
        assert any(f["state"] == "streaming" and f["image"] for f in detail["frames"]), detail["frames"][:5]
    finally:
        console.http.post(f"/api/v1/control/views/{view}/end")
        console.http.delete(f"/api/v1/control/endpoints/{agent.endpoint_id}")


def test_over_https_the_agent_trusts_only_its_server_and_proves_itself_with_a_certificate(agent_factory, console):
    if not TLS:
        import pytest
        pytest.skip("the server of this run has no encrypted address")
    assert console.http.put("/api/v1/settings/agent-mtls", json={"mode": "required"}).status_code == 200
    try:
        agent = agent_factory(DLP_SERVER_URL=TLS["url"], DLP_SERVER_CA_FILE=TLS["ca"]).enroll()
        endpoint = wait_for(lambda: (lambda e: e if e and e["certificate"]["issued"] else None)(console.endpoint(agent.endpoint_id)), 60,
                            what="the certificate of the agent")
        assert "mtls.software" in wait_for(lambda: (console.endpoint(agent.endpoint_id) or {}).get("capabilities"), what="capabilities")
        assert (agent.data / "client-cert.pem").exists() and (agent.data / "client-key.bin").exists()
        assert endpoint["status"] == "active"
        # With the certificate required, the exchange goes on: a heartbeat after the certificate was issued.
        seen = endpoint["last_seen"]
        wait_for(lambda: console.endpoint(agent.endpoint_id)["last_seen"] != seen, 40, what="an exchange that presents the certificate")
        # An agent that does not know the authority of the installation does not talk to the server at all.
        stranger = agent_factory(DLP_SERVER_URL=TLS["url"])
        stranger.start(console.token())
        time.sleep(12)
        assert console.endpoint(stranger.hostname) is None
    finally:
        assert console.http.put("/api/v1/settings/agent-mtls", json={"mode": "optional"}).status_code == 200
