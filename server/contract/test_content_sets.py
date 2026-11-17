"""Reference documents and exports of exact data (ТЗ 2.1, CI-06 and CI-07).

A reference document is uploaded and kept as the hashes of its shingles; an export of exact data is hashed by the
console with the key of the installation and arrives as hashes. The console check of a document, the events of the
agent and the agent's own copy of the sets are checked here; the numbers themselves are cross-checked by the Go tests
and the self-test of the agent.
"""

import base64
import hashlib
import hmac
import io
import re
import zipfile
from uuid import uuid4

from app.database import now
from test_archives import docx
from test_removable_block import publish, stored
from test_system import client, make_agent, make_policy  # noqa: F401

REFERENCE = (
    "Положение о защите персональных данных обучающихся и работников университета. "
    "Настоящее положение определяет порядок обработки, хранения и передачи персональных данных. "
    "Доступ к персональным данным имеют только работники, которым он необходим для исполнения обязанностей. "
    "Білім алушылар мен қызметкерлердің дербес деректерін қорғау туралы ереже. "
    "Персональные данные не передаются третьим лицам без письменного согласия субъекта, кроме случаев, установленных законом. "
    "Ответственность за нарушение порядка обработки несут руководители структурных подразделений."
)


def words(text):
    return [w for w in re.split(r"[^\w]+|_", text.lower().replace("ё", "е")) if w]


def keyed(key, kind, value):
    if kind == "iin":
        value = re.sub(r"[^0-9]", "", value)
    else:
        value = " ".join(words(value))
    return hmac.new(key, (kind + ":" + value).encode(), hashlib.sha256).digest()[:8].hex()


def check(c, name, data):
    r = c.post("/api/v1/inspection", files={"file": (name, data, "application/octet-stream")})
    assert r.status_code == 200, r.text
    return r.json()


def add_reference(c, text=REFERENCE, name=None):
    return c.post("/api/v1/content-sets/fingerprints", files={"file": ("положение.docx", docx(text), "application/octet-stream")},
                  data={"name": name or "Положение " + uuid4().hex[:6], "description": "Синтетический эталон"})


def test_a_reference_document(client):
    r = add_reference(client)
    assert r.status_code == 201, r.text
    reference = r.json()
    assert reference["kind"] == "fingerprint" and reference["items"] >= 8 and "data" not in reference and "text" not in reference, reference
    assert client.get("/api/v1/content-sets").json()[0]["id"] == reference["id"]
    # Too short to be told apart from ordinary text.
    r = add_reference(client, text="Короткая записка.")
    assert r.status_code == 422, r.text

    rule = make_policy(client, name="Копии положения " + uuid4().hex[:6], channel="file", condition="fingerprint", value=reference["id"],
                       minimum_matches=50, mode="audit", inspect_content=True, location="any", department="")
    assert publish(client, rule).status_code == 200
    try:
        copy = check(client, "копия.docx", docx("Сопроводительное письмо. " + REFERENCE + " С уважением."))
        share = {x["id"]: x["count"] for x in copy["classifications"]}.get("fingerprint:" + reference["id"])
        assert share == 100 and rule["id"] in [m["id"] for m in copy["matches"]], copy
        # The same document inside an archive.
        packed = io.BytesIO()
        with zipfile.ZipFile(packed, "w") as z:
            z.writestr("вложение/копия.docx", docx(REFERENCE))
        assert rule["id"] in [m["id"] for m in check(client, "архив.zip", packed.getvalue())["matches"]]
        other = check(client, "другое.docx", docx("Расписание занятий на весенний семестр. Лекции начинаются в девять утра в главном корпусе."))
        assert rule["id"] not in [m["id"] for m in other["matches"]], other
        # Archived: the hashes are gone and the rule no longer finds anything.
        assert client.post(f"/api/v1/content-sets/{reference['id']}/archive").status_code == 200
        assert rule["id"] not in [m["id"] for m in check(client, "копия.docx", docx(REFERENCE))["matches"]]
        r = client.post("/api/v1/policies", json={"name": "Снятый эталон " + uuid4().hex[:6], "channel": "file", "condition": "fingerprint",
                                                  "value": reference["id"], "mode": "audit", "inspect_content": True, "location": "any"})
        assert r.status_code == 422, r.text
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "archived"})


def test_an_export_of_exact_data(client):
    key = base64.b64decode(client.get("/api/v1/content-sets/edm-key").json()["key"])
    assert len(key) == 32
    rows = [[keyed(key, "iin", "900515300018"), keyed(key, "text", "Иванов")], [keyed(key, "iin", "880101400025"), keyed(key, "text", "Петрова")]]
    # Plain values are refused: only hashes are taken.
    r = client.post("/api/v1/content-sets/edm", json={"name": "Студенты", "columns": [{"name": "ИИН", "type": "iin"}], "minimum_fields": 1, "rows": [["900515300018"]]})
    assert r.status_code == 422, r.text
    r = client.post("/api/v1/content-sets/edm", json={"name": "Студенты " + uuid4().hex[:6], "columns": [{"name": "ИИН", "type": "iin"}, {"name": "Фамилия", "type": "text"}],
                                                      "minimum_fields": 2, "rows": rows})
    assert r.status_code == 201, r.text
    export = r.json()
    assert export["items"] == 2 and export["settings"]["minimum_fields"] == 2
    # A rule of the other kind may not name it.
    r = client.post("/api/v1/policies", json={"name": "Не тот вид " + uuid4().hex[:6], "channel": "file", "condition": "fingerprint", "value": export["id"],
                                              "mode": "audit", "inspect_content": True, "location": "any"})
    assert r.status_code == 422, r.text

    identity, headers, _ = make_agent(client, department="Учебный отдел")
    rule = make_policy(client, name="Выгрузка студентов " + uuid4().hex[:6], channel="file", condition="edm", value=export["id"],
                       minimum_matches=1, mode="audit", inspect_content=True, location="any", department="Учебный отдел")
    assert publish(client, rule).status_code == 200
    try:
        found = check(client, "список.txt", "Иванов, ИИН 900515300018 — отчислен. Петрова — без номера.".encode())
        assert {x["id"]: x["count"] for x in found["classifications"]}.get("edm:" + export["id"]) == 1, found
        assert rule["id"] in [m["id"] for m in found["matches"]], found
        # The agent learns the version with its policies and gets the hashes and the key.
        version = client.get("/api/v1/agents/policy", headers=headers).json()["content_sets"]
        assert version
        sets = client.get("/api/v1/agents/content-sets", headers=headers).json()
        assert sets["version"] == version and base64.b64decode(sets["edm_key"]) == key
        mine = next(s for s in sets["sets"] if s["id"] == export["id"])
        assert mine["columns"] == 2 and mine["minimum_fields"] == 2 and len(base64.b64decode(mine["hashes"])) == 4 * 8
        # What the agent found is decided by the server too.
        event = {"event_id": str(uuid4()), "event_type": "file.inspected", "occurred_at": now(),
                 "details": {"path": "C:\\Users\\a\\список.xlsx", "inspection_status": "inspected", "classifications": [{"id": "edm:" + export["id"], "count": 2}],
                             "local_rule_matches": [], "rule_errors": [], "enforcement_status": "audit"}}
        assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]}).status_code == 200
        assert rule["id"] in [m["id"] for m in stored(client, identity, event["event_id"])["matches"]]
        # Archived: the version changes and the agent gets nothing more.
        assert client.post(f"/api/v1/content-sets/{export['id']}/archive").status_code == 200
        assert client.get("/api/v1/agents/policy", headers=headers).json()["content_sets"] != version
        assert all(s["id"] != export["id"] for s in client.get("/api/v1/agents/content-sets", headers=headers).json()["sets"])
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "archived"})
