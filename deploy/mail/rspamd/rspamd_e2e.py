"""The rspamd module of University DLP against a real rspamd and a real dlp-server (Linux build), on a test machine.

    python3 rspamd_e2e.py <dlp-server> <dlp.lua> <dlp_selftest.lua>

Only on a test machine, NEVER on the mail server: it stops every rspamd of the machine (pkill) and runs its own. Beyond
that nothing of the computer is changed but a work folder in /tmp and the file /etc/rspamd/rspamd.local.lua, which is
removed at the end; rspamd and the server run as plain processes and are stopped at the end."""

import base64
import json
import os
import shutil
import signal
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from http.cookiejar import CookieJar

SERVER_BIN, PLUGIN, SELFTEST = sys.argv[1:4]
WORK = "/tmp/dlp-mail-e2e"
PORT = 18080
BASE = f"http://127.0.0.1:{PORT}"
PASSWORD = "Mail-E2E-" + uuid.uuid4().hex + "-7a!"
IIN = "900515300018"
LOCAL_LUA = "/etc/rspamd/rspamd.local.lua"
failures = []


def check(ok, what):
    print(("  ok   " if ok else "  FAIL ") + what, flush=True)
    if not ok:
        failures.append(what)


jar = CookieJar()
opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(jar))


def api(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    request = urllib.request.Request(BASE + path, data=data, method=method, headers={"Content-Type": "application/json"})
    try:
        with opener.open(request, timeout=60) as response:
            return response.status, json.loads(response.read() or b"null")
    except urllib.error.HTTPError as error:
        return error.code, error.read().decode("utf-8", "replace")


def rspamd(raw, user="aigerim@kaztbu.edu.kz", rcpt="someone@gmail.com"):
    headers = {"From": "aigerim@kaztbu.edu.kz", "Rcpt": rcpt}
    if user:
        headers["User"] = user
    request = urllib.request.Request("http://127.0.0.1:11333/checkv2", data=raw, method="POST", headers=headers)
    with urllib.request.urlopen(request, timeout=120) as response:
        return json.loads(response.read())


def letter(subject, text, attachment=None):
    head = (f"From: Aigerim <aigerim@kaztbu.edu.kz>\r\nTo: someone@gmail.com\r\nSubject: =?utf-8?B?{base64.b64encode(subject.encode()).decode()}?=\r\n"
            f"Message-ID: <{uuid.uuid4().hex}@kaztbu.edu.kz>\r\nDate: Tue, 24 Nov 2026 10:00:00 +0500\r\nMIME-Version: 1.0\r\n")
    if attachment is None:
        return (head + "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + text + "\r\n").encode()
    name, content = attachment
    return (head + 'Content-Type: multipart/mixed; boundary="b1"\r\n\r\n--b1\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n' + text + "\r\n"
            + f'--b1\r\nContent-Type: text/csv\r\nContent-Disposition: attachment; filename="{name}"\r\nContent-Transfer-Encoding: base64\r\n\r\n'
            + base64.encodebytes(content).decode().replace("\n", "\r\n") + "--b1--\r\n").encode()


def symbol(result, name):
    return result.get("symbols", {}).get(name)


def wait_http(url, seconds=30):
    deadline = time.time() + seconds
    while time.time() < deadline:
        try:
            urllib.request.urlopen(url, timeout=2).read()
            return True
        except urllib.error.HTTPError:
            return True
        except Exception:
            time.sleep(0.3)
    return False


def publish(name, **policy):
    status, created = api("POST", "/api/v1/policies", {"name": name, "channel": "email", "condition": "classifier", "value": "kz_iin", "mode": "block",
                                                       "inspect_content": True, "severity": "high", "department": ""} | policy)
    assert status == 201, created
    api("POST", f"/api/v1/policies/{created['id']}/review", {"version": created["version"], "comment": "Проверено перед публикацией"})
    status, answer = api("POST", f"/api/v1/policies/{created['id']}/status", {"status": "active"})
    assert status == 200, answer


shutil.rmtree(WORK, ignore_errors=True)
os.makedirs(WORK + "/data")
shutil.copy(SERVER_BIN, WORK + "/dlp-server")
os.chmod(WORK + "/dlp-server", 0o755)
env = dict(os.environ, DATABASE_URL=f"sqlite:///{WORK}/data/dlp.db", DLP_ADMIN_PASSWORD=PASSWORD, DLP_KEY_FILE=WORK + "/data/mfa.key",
           DLP_AUDIT_KEY_FILE=WORK + "/data/audit.key", DLP_EVIDENCE_KEY_FILE=WORK + "/data/evidence.key", DLP_LISTEN=f"127.0.0.1:{PORT}",
           DLP_MFA="off", DLP_DEFAULT_POLICIES="off")
processes = []
try:
    subprocess.run([WORK + "/dlp-server", "migrate"], env=env, cwd=WORK, check=True, stdout=subprocess.DEVNULL)
    server = subprocess.Popen([WORK + "/dlp-server"], env=env, cwd=WORK, stdout=open(WORK + "/server.log", "w"), stderr=subprocess.STDOUT)
    processes.append(server)
    check(wait_http(BASE + "/api/v1/health"), "dlp-server (Linux build) is up")
    status, _ = api("POST", "/api/v1/auth/login", {"username": "admin", "password": PASSWORD})
    check(status == 200, "signed in to the console API")
    status, gateway = api("POST", "/api/v1/mail-gateways", {"name": "mail.kaztbu.edu.kz", "enforce": True})
    check(status == 201 and gateway["token"].startswith("dlpmail_"), "a mail gateway is added and its token shown once")
    publish("ИИН в письмах: блокировка")
    word = "смета-" + uuid.uuid4().hex[:6]
    publish("Сметы: задержка до решения ИБ", condition="keyword", value=word, mode="approval", severity="medium")
    token_file = WORK + "/university-dlp.token"
    with open(token_file, "w") as handle:
        handle.write(gateway["token"] + "\n")
    os.chmod(token_file, 0o644)
    os.chmod(WORK, 0o755)

    # The module as on the mail server: rspamd runs rspamd.local.lua of its local configuration.
    shutil.copy(PLUGIN, LOCAL_LUA)
    rspamd_env = dict(os.environ, DLP_MAIL_CHECK_URL=BASE + "/api/v1/mail-gateway/check", DLP_MAIL_TOKEN_FILE=token_file)
    test = subprocess.run(["rspamadm", "configtest"], env=rspamd_env, capture_output=True, text=True)
    check(test.returncode == 0 and "syntax OK" in test.stdout, "rspamadm configtest: syntax OK (" + (test.stdout + test.stderr).strip()[-200:] + ")")
    selftest = subprocess.run(["rspamadm", "lua", SELFTEST], env=dict(os.environ, DLP_LUA=PLUGIN), capture_output=True, text=True)
    result_line = [line for line in selftest.stdout.splitlines() if line.startswith("RESULT")]
    check(selftest.returncode == 0 and result_line and result_line[0].split()[1].split("/")[0] == result_line[0].split()[1].split("/")[1],
          "local detectors: " + (result_line[0] if result_line else selftest.stdout[-300:] + selftest.stderr[-300:]))
    # Another rspamd on the ports (one the package started) would answer instead of this one.
    subprocess.run(["pkill", "-x", "rspamd"], check=False)
    time.sleep(2)
    check(not wait_http("http://127.0.0.1:11333/ping", 1), "no other rspamd answers on its ports")
    log = open(WORK + "/rspamd.log", "w")
    daemon = subprocess.Popen(["rspamd", "-f", "-u", "_rspamd", "-g", "_rspamd"] + (["-d"] if os.environ.get("DLP_E2E_DEBUG") else []), env=rspamd_env, stdout=log, stderr=subprocess.STDOUT)
    processes.append(daemon)
    check(wait_http("http://127.0.0.1:11333/ping", 60), "rspamd is up with the module")

    clean = rspamd(letter("Встреча", "Встречаемся в 15:00 в аудитории 305."))
    check(clean["action"] != "reject" and not symbol(clean, "KZ_DLP_OUTBOUND") and not symbol(clean, "KZ_DLP_UNREACHABLE"),
          f"a clean letter goes ({clean['action']})")
    refused = rspamd(letter("Список группы", "Во вложении список.", ("список.csv", f"ФИО;ИИН\r\nСейткали Алия;{IIN}\r\n".encode())))
    message = refused.get("messages", {}).get("smtp_message", "")
    out = symbol(refused, "KZ_DLP_OUTBOUND") or {}
    check(refused["action"] == "reject" and "kz_iin:1" in out.get("options", []) and "ИИН в письмах" in message,
          f"an IIN in an attachment (read on the DLP server) is refused with the reason: {refused['action']} {out.get('options')} «{message[:90]}»")
    held = rspamd(letter("Смета " + word, "Смета проекта."))
    message = held.get("messages", {}).get("smtp_message", "")
    check(held["action"] == "reject" and "задержано" in message and "MAIL-" in message, f"a letter of an Approval rule is held: «{message[:120]}»")
    inbound = rspamd(letter("Входящее", f"ИИН {IIN}"), user=None)
    check(not symbol(inbound, "KZ_DLP_OUTBOUND") and inbound["action"] != "reject", "an inbound letter (no authenticated user) is not checked")

    status, events = api("GET", f"/api/v1/events?endpoint_id={gateway['endpoint_id']}&limit=50")
    types = sorted(e["event_type"] + ":" + e["outcome"] for e in events["items"])
    check("email.attachment:blocked" in types and "email.message:held" in types, f"the events are in the console: {types}")
    status, waiting = api("GET", "/api/v1/mail/held?status=held")
    check(status == 200 and len(waiting) == 1 and waiting[0]["subject"] == "Смета " + word and waiting[0]["sender"] == "aigerim@kaztbu.edu.kz",
          "the held letter is in «Почта → Задержанные письма»")

    # Neither a clean message nor an attachment should pass without a central verdict in enforcement mode.
    server.send_signal(signal.SIGTERM)
    server.wait(timeout=30)
    alone = rspamd(letter("Без сервера", "Файл во вложении.", ("список.csv", f"ИИН\r\n{IIN}\r\n".encode())))
    check(alone["action"] == "soft reject" and symbol(alone, "KZ_DLP_UNREACHABLE"),
          f"without the DLP server a letter with an attachment gets a temporary refusal ({alone['action']})")
    alone_clean = rspamd(letter("Без сервера", "Обычное письмо."))
    check(alone_clean["action"] == "soft reject" and symbol(alone_clean, "KZ_DLP_UNREACHABLE"), "without the DLP server a clean letter can be retried later")
finally:
    for process in reversed(processes):
        if process.poll() is None:
            process.send_signal(signal.SIGTERM)
            try:
                process.wait(timeout=30)
            except subprocess.TimeoutExpired:
                process.kill()
    if os.path.exists(LOCAL_LUA):
        os.remove(LOCAL_LUA)
    if failures:
        print("--- rspamd log (tail) ---")
        try:
            print(open(WORK + "/rspamd.log").read()[-2000:])
            lines = [l for l in open("/var/log/rspamd/rspamd.log", encoding="utf-8", errors="replace").read().splitlines()[-20000:]
                     if ("university" in l or "KZ_DLP" in l or "http" in l.lower() or "error" in l.lower()) and "map" not in l]
            print(chr(10).join(lines[-60:]))
            print("--- server log (tail) ---")
            print(open(WORK + "/server.log").read()[-3000:])
        except OSError:
            pass
    shutil.rmtree(WORK, ignore_errors=True)
print("RESULT:", "PASS" if not failures else "FAIL (" + str(len(failures)) + ")")
sys.exit(1 if failures else 0)
