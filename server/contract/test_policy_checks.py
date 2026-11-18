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
