"""Files read by their bytes, archives opened, and the condition «Содержимое не проверено» (ТЗ 2.1, CI-04, CI-08, CI-09).

The console check of a document runs the parser of the server; the agent sends the result of its own parser, which
answers alike (agent-windows/DocumentReader.cs, server/internal/inspect). Archive samples were made by RAR 5, 7-Zip and
Info-ZIP (server/internal/inspect/testdata); the IIN in them is made up.
"""

import io
import zipfile
from pathlib import Path
from uuid import uuid4

from app.database import now
from test_removable_block import publish, stored
from test_system import client, make_agent, make_policy  # noqa: F401

SAMPLES = Path(__file__).resolve().parent.parent / "internal" / "inspect" / "testdata"
IIN = "900515300018"


def archive(*entries):
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for name, data in entries:
            z.writestr(name, data)
    return out.getvalue()


def docx(text):
    return archive(("[Content_Types].xml", "<Types/>"),
                   ("word/document.xml", '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>'
                    + text + "</w:t></w:r></w:p></w:body></w:document>"))


def check(c, name, data):
    r = c.post("/api/v1/inspection", files={"file": (name, data, "application/octet-stream")})
    assert r.status_code == 200, r.text
    assert "text" not in r.json()
    return r.json()


def found(result):
    return {item["id"]: item["count"] for item in result["classifications"]}


def test_archives_and_documents_are_read_by_their_bytes(client):
    rule = make_policy(client, name="ИИН в документах " + uuid4().hex[:6], channel="file", condition="classifier", value="kz_iin",
                       mode="audit", inspect_content=True, location="any", department="")
    assert publish(client, rule).status_code == 200
    try:
        # A Word document inside a ZIP inside the console check: the IIN is found and the rule matches.
        result = check(client, "документы.zip", archive(("заявление.docx", docx("ИИН " + IIN)), ("readme.txt", "Обычный текст.")))
        assert result["status"] == "inspected" and result["format"] == "zip" and result["archive_documents"] == 2, result
        assert found(result).get("kz_iin") == 1 and rule["id"] in [m["id"] for m in result["matches"]], result
        # RAR (solid) and 7z made by the real programs.
        for name, kind in (("plain.rar", "rar"), ("solid.rar", "rar"), ("plain.7z", "7z")):
            result = check(client, name, (SAMPLES / name).read_bytes())
            assert result["status"] == "inspected" and result["format"] == kind and found(result).get("kz_iin") == 1, (name, result)
        # A document renamed to a picture is read as the document it is.
        result = check(client, "отпуск.jpg", docx("ИИН " + IIN))
        assert result["format"] == "docx" and found(result).get("kz_iin") == 1, result
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "archived"})


def test_an_encrypted_archive_is_not_inspected_and_the_rule_decides(client):
    rule = make_policy(client, name="Зашифрованные архивы " + uuid4().hex[:6], channel="file", condition="uninspected", value="encrypted",
                       mode="audit", inspect_content=True, location="any", department="")
    assert rule["value"] == "encrypted"
    assert publish(client, rule).status_code == 200
    try:
        for name in ("encrypted-aes.zip", "encrypted-zipcrypto.zip", "encrypted-headers.rar", "encrypted-files.7z"):
            result = check(client, name, (SAMPLES / name).read_bytes())
            assert result["status"] == "not_inspected" and result["reason"] == "encrypted", (name, result)
            assert rule["id"] in [m["id"] for m in result["matches"]], (name, result)
        # A file that is simply of another kind is not what the rule is about.
        result = check(client, "видео.mp4", b"\x00\x00\x00\x18ftypmp42" + bytes(64))
        assert result["status"] == "not_inspected" and result["reason"] == "unsupported_format", result
        assert rule["id"] not in [m["id"] for m in result["matches"]], result
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "archived"})


def test_the_condition_is_validated(client):
    base = {"name": "Не проверено " + uuid4().hex[:6], "channel": "file", "condition": "uninspected", "mode": "audit", "location": "any", "department": ""}
    r = client.post("/api/v1/policies", json=base | {"value": "encrypted, nonsense", "inspect_content": True})
    assert r.status_code == 422 and "nonsense" in r.text, r.text
    r = client.post("/api/v1/policies", json=base | {"value": "encrypted", "inspect_content": False})
    assert r.status_code == 422, r.text
    r = client.post("/api/v1/policies", json=base | {"channel": "usb", "value": "encrypted", "inspect_content": True})
    assert r.status_code == 422, r.text
    r = client.post("/api/v1/policies", json=base | {"value": " encrypted , damaged ", "inspect_content": True})
    assert r.status_code == 201 and r.json()["value"] == "encrypted,damaged", r.text


def test_the_agent_reports_an_encrypted_upload(client):
    identity, headers, _ = make_agent(client, department="Деканат")
    rule = make_policy(client, name="Зашифрованное в браузере " + uuid4().hex[:6], channel="web", condition="uninspected", value="encrypted",
                       mode="alert", inspect_content=True, department="Деканат")
    assert publish(client, rule).status_code == 200
    try:
        # The agent receives the rule with its condition.
        delivered = {p["id"]: p for p in client.get("/api/v1/agents/policy", headers=headers).json()["policies"]}
        assert delivered[rule["id"]]["condition"] == "uninspected" and delivered[rule["id"]]["value"] == "encrypted"
        locked = {"event_id": str(uuid4()), "event_type": "web.upload", "occurred_at": now(),
                  "details": {"filename": "архив.7z", "domain": "web.telegram.org", "inspection_status": "not_inspected", "reason": "encrypted",
                              "detected_format": "7z", "classifications": [], "key_containers": [], "enforcement_status": "audit"}}
        clean = {"event_id": str(uuid4()), "event_type": "web.upload", "occurred_at": now(),
                 "details": {"filename": "фото.heic", "domain": "web.telegram.org", "inspection_status": "not_inspected", "reason": "unsupported_format",
                             "classifications": [], "key_containers": [], "enforcement_status": "audit"}}
        assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [locked, clean]}).status_code == 200
        assert rule["id"] in [m["policy_id"] if "policy_id" in m else m["id"] for m in stored(client, identity, locked["event_id"])["matches"]]
        assert not stored(client, identity, clean["event_id"])["matches"]
        assert stored(client, identity, locked["event_id"])["details"]["detected_format"] == "7z"
    finally:
        client.post("/api/v1/policies/" + rule["id"] + "/status", json={"status": "archived"})
