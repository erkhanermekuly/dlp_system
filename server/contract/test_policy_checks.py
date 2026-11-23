"""Policies before publication (ТЗ 2.1): PL-05 the check of fields, condition, repetition and conflicts with active
rules; PL-06 a test of a rule on a set of control documents with the number of matches."""

import io
import zipfile
from uuid import uuid4

from test_system import client, make_policy  # noqa: F401


def iin():
    prefix = "99010130001"
    digits = list(map(int, prefix))
    check = sum(d * w for d, w in zip(digits, range(1, 12))) % 11
    if check == 10:
        check = sum(d * w for d, w in zip(digits, [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2])) % 11
    return prefix + str(check)


def test_check_before_publication(client):
    department = "Check " + uuid4().hex[:6]
    word = "секрет-" + uuid4().hex[:6]
    blocking = make_policy(client, name="Блок " + word, channel="file", condition="keyword", value=word, mode="block", department=department,
                           location="removable", inspect_content=True)
    assert client.post("/api/v1/policies/" + blocking["id"] + "/review", json={"version": blocking["version"], "comment": "Условие и область действия проверены"}).status_code in (200, 201)
    published = client.post("/api/v1/policies/" + blocking["id"] + "/status", json={"status": "active"})
    assert published.status_code == 200, published.text
    try:
        draft = {"name": "Регистрация " + word, "channel": "file", "condition": "keyword", "value": word, "mode": "alert", "department": department}
        found = client.post("/api/v1/policies/check", json={"policy": draft}).json()
        conflict = [f for f in found["findings"] if f["kind"] == "conflict"]
        assert conflict and conflict[0]["policy_id"] == blocking["id"] and "блокирует" in conflict[0]["message"], found
        assert found["can_publish"] is True  # a conflict is shown, the officer decides
        # Another department: no conflict.
        elsewhere = client.post("/api/v1/policies/check", json={"policy": draft | {"department": "Другое " + uuid4().hex[:4]}}).json()
        assert not [f for f in elsewhere["findings"] if f.get("policy_id") == blocking["id"]]
        # The same rule again: a repetition, not publishable.
        same = client.post("/api/v1/policies/check", json={"policy": draft | {"mode": "block", "location": "removable", "inspect_content": True}}).json()
        assert any(f["kind"] == "duplicate" for f in same["findings"]) and same["can_publish"] is False
        # Fields and syntax.
        broken = client.post("/api/v1/policies/check", json={"policy": draft | {"condition": "regex", "value": "([", "department": ""}}).json()
        assert any(f["kind"] == "invalid" and "выражение" in f["message"] for f in broken["findings"]), broken
        empty = client.post("/api/v1/policies/check", json={"policy": draft | {"value": ""}}).json()
        assert any(f["kind"] == "missing" and f["field"] == "value" for f in empty["findings"])
        # A stored policy is checked by its identifier and is not its own conflict.
        stored = client.post("/api/v1/policies/check", json={"id": blocking["id"]}).json()
        assert not [f for f in stored["findings"] if f.get("policy_id") == blocking["id"]]
    finally:
        client.post("/api/v1/policies/" + blocking["id"] + "/status", json={"status": "paused"})


def test_policy_on_a_set_of_documents(client):
    value = iin()
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as z:
        z.writestr("inside/список.txt", "Студент ИИН " + value)
    files = [
        ("files", ("ведомость.txt", ("Ведомость. ИИН " + value).encode("utf-8"), "text/plain")),
        ("files", ("письмо.txt", "Добрый день, совещание в среду.".encode("utf-8"), "text/plain")),
        ("files", ("архив.zip", archive.getvalue(), "application/zip")),
    ]
    rule = {"name": "ИИН в файлах", "channel": "file", "condition": "classifier", "value": "kz_iin", "inspect_content": True, "mode": "alert"}
    import json

    answer = client.post("/api/v1/policies/corpus-test", data={"policy": json.dumps(rule)}, files=files)
    assert answer.status_code == 200, answer.text
    result = answer.json()
    assert result["documents"] == 3 and result["matched"] == 2 and result["not_matched"] == 1, result
    by_name = {item["filename"]: item for item in result["items"]}
    assert by_name["ведомость.txt"]["matched"] and by_name["архив.zip"]["matched"] and not by_name["письмо.txt"]["matched"]
    assert any(c["id"] == "kz_iin" for c in by_name["ведомость.txt"]["classifications"])
    # A rule that is not valid is refused before any document is read.
    bad = client.post("/api/v1/policies/corpus-test", data={"policy": json.dumps(rule | {"condition": "regex", "value": "(["})}, files=files[:1])
    assert bad.status_code == 422
    assert client.post("/api/v1/policies/corpus-test", data={"policy": json.dumps(rule)}).status_code == 422


def test_web_rules_on_a_set_of_documents(client):
    """PL-06 for the rules of the browser: the documents are taken as sent to a site of the rule, by the event the agent
    sends for them (web.upload). A rule limited to sites (the ready-made «Персональные данные в ИИ-сервисах») and a rule
    on «content not inspected» (an encrypted archive sent through the browser) matched no document at all."""
    import json
    from pathlib import Path

    samples = Path(__file__).resolve().parent.parent / "internal" / "inspect" / "testdata"

    def tried(rule, files):
        answer = client.post("/api/v1/policies/corpus-test", data={"policy": json.dumps(rule)}, files=files)
        assert answer.status_code == 200, answer.text
        return {item["filename"]: item["matched"] for item in answer.json()["items"]}

    documents = [("files", ("согласие.txt", "Согласие на обработку персональных данных студента".encode("utf-8"), "text/plain")),
                 ("files", ("письмо.txt", "Добрый день, совещание в среду.".encode("utf-8"), "text/plain"))]
    ai = {"name": "Персональные данные в ИИ-сервисах", "channel": "web", "condition": "classifier", "value": "personal_data_marker",
          "inspect_content": True, "mode": "block", "location": "any", "sites": ["category:ai"]}
    assert tried(ai, documents) == {"согласие.txt": True, "письмо.txt": False}
    # A site of the category the rule spares is not the one the test sends to: the content decides.
    assert tried(ai | {"exceptions": ["aistudio.google.com"]}, documents) == {"согласие.txt": True, "письмо.txt": False}
    assert tried(ai | {"sites": ["files.example.kz"]}, documents) == {"согласие.txt": True, "письмо.txt": False}

    locked = [("files", ("архив.zip", (samples / "encrypted-zipcrypto.zip").read_bytes(), "application/zip")),
              ("files", ("письмо.txt", "Добрый день, совещание в среду.".encode("utf-8"), "text/plain"))]
    encrypted = {"name": "Зашифрованные архивы через браузер", "channel": "web", "condition": "uninspected", "value": "encrypted",
                 "inspect_content": True, "mode": "block", "location": "any"}
    assert tried(encrypted, locked) == {"архив.zip": True, "письмо.txt": False}
    # The same rule for files on media, as before.
    assert tried(encrypted | {"channel": "file", "location": "removable"}, locked) == {"архив.zip": True, "письмо.txt": False}


def test_rule_limited_to_sites_and_categories(client):
    """WB-04: a rule of the channel «web» limited to sites — domains and categories — concerns only those sites; the agent
    gets the categories as domains."""
    from test_system import make_agent

    department = "Sites " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    bad = {"name": "Сайты " + uuid4().hex[:4], "channel": "web", "condition": "any", "department": department}
    assert client.post("/api/v1/policies", json=bad | {"sites": ["category:nonsense"]}).status_code == 422
    assert client.post("/api/v1/policies", json=bad | {"sites": ["not a domain"]}).status_code == 422
    assert client.post("/api/v1/policies", json=bad | {"channel": "usb", "condition": "untrusted", "sites": ["dropbox.com"]}).status_code == 422
    rule = make_policy(client, name="Облака " + uuid4().hex[:4], channel="web", condition="any", department=department, create_incident=False,
                       sites=["category:cloud", "https://Files.Example.KZ/upload"])
    assert rule["sites"] == ["category:cloud", "files.example.kz"]
    assert client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "active"}).status_code == 200
    try:
        delivered = next(p for p in client.get("/api/v1/agents/policy", headers=headers).json()["policies"] if p["id"] == rule["id"])
        assert "drive.google.com" in delivered["site_domains"] and "files.example.kz" in delivered["site_domains"]
        sent = []
        for domain in ["drive.google.com", "www.dropbox.com", "files.example.kz", "mail.kaztbu.edu.kz", "dropbox.com.evil.org"]:
            event = {"event_id": str(uuid4()), "event_type": "web.upload", "occurred_at": __import__("app.database", fromlist=["now"]).now(),
                     "details": {"filename": "отчёт.docx", "domain": domain}}
            sent.append((domain, event["event_id"]))
            assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [event]}).status_code == 200
        events = {e["id"]: e for e in client.get("/api/v1/events", params={"endpoint_id": identity["endpoint_id"]}).json()["items"]}
        matched = {domain for domain, eid in sent if any(m["id"] == rule["id"] for m in events[eid]["matches"])}
        assert matched == {"drive.google.com", "www.dropbox.com", "files.example.kz"}, matched
        assert any(c["key"] == "ai" for c in client.get("/api/v1/site-categories").json())
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "paused"})
