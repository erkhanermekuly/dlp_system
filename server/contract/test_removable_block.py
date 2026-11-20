"""Block of a file on a removable medium (mechanism agent.removable.quarantine).

A file policy in the mode Block with the location «съёмный носитель» is carried out by the agent: the file that
matched is moved from the medium into the agent's quarantine. The server publishes such a rule, hands the agent the
list of trusted media it needs to decide on the spot, and records for every file what really happened.
"""

from uuid import uuid4

from test_enterprise import future
from test_system import client, make_agent, make_policy  # noqa: F401
from app.database import now


def block_policy(c, **changes):
    # The exception is there to make every rule of these tests a different rule: the same rule is not published twice.
    return make_policy(c, **({"name": "Блокировка ИИН на носителях " + uuid4().hex[:6], "channel": "file", "condition": "classifier", "value": "kz_iin",
                              "mode": "block", "location": "untrusted_removable", "inspect_content": True, "severity": "high",
                              "exceptions": ["never-" + uuid4().hex]} | changes))


def publish(c, p):
    return c.post("/api/v1/policies/" + p["id"] + "/status", json={"status": "active"})


def published(c, **changes):
    p = block_policy(c, **changes)
    r = c.post("/api/v1/policies/" + p["id"] + "/review", json={"version": p["version"], "comment": "Условие и область действия проверены"})
    assert r.status_code in (200, 201), r.text
    r = publish(c, p)
    assert r.status_code == 200, r.text
    return p


def inspected(serial, status, classifications, **more):
    details = {"path": "E:\\ведомость.pdf", "removable": True, "serial": serial, "transport": "usb", "inspection_status": "inspected",
               "classifications": classifications, "local_rule_matches": [], "rule_errors": [], "enforcement_status": status} | more
    return {"event_id": str(uuid4()), "event_type": "file.inspected", "occurred_at": now(), "details": details}


def stored(c, identity, event_id):
    return next(x for x in c.get("/api/v1/events?endpoint_id=" + identity["endpoint_id"]).json()["items"] if x["id"] == event_id)


def test_what_may_be_published(client):
    # Anywhere on the disk: there is nothing the agent could do about such a file.
    r = publish(client, block_policy(client, location="any"))
    assert r.status_code == 422 and "съёмных носителях" in r.json()["detail"], r.text
    # By content, without the permission to read content.
    r = publish(client, block_policy(client, condition="keyword", value="секретно", inspect_content=False, location="removable"))
    assert r.status_code == 422 and "содержим" in r.json()["detail"], r.text
    # A blocking rule is confirmed before it is published, like a critical one.
    p = block_policy(client)
    r = publish(client, p)
    assert r.status_code == 422 and "подтвердите" in r.json()["detail"], r.text
    assert client.post("/api/v1/policies/" + p["id"] + "/review", json={"version": p["version"], "comment": "Условие и область действия проверены"}).status_code in (200, 201)
    assert publish(client, p).status_code == 200
    # Without reading content: any file, or files of a kind.
    published(client, condition="extension", value="pdf, docx", inspect_content=False, location="removable", department="Отдел кадров " + uuid4().hex[:4])
    # The check of a rule in the console says what the rule would do.
    config = {k: p[k] for k in ("name", "channel", "condition", "value", "mode", "location", "inspect_content", "severity", "department", "exceptions")}
    r = client.post("/api/v1/policies/test", json={"policy": config, "event_type": "file.test",
                                                   "details": {"removable": True, "trusted": False, "classifications": [{"id": "kz_iin", "count": 1}]}})
    assert r.status_code == 200, r.text
    assert r.json()["matched"] is True and r.json()["enforcement_status"] == "quarantine", r.text


def test_the_agent_gets_the_rule_and_the_trusted_media(client):
    identity, headers, _ = make_agent(client)
    serial = "TRUSTED-" + uuid4().hex[:8]
    r = client.post("/api/v1/trusted-devices", json={"serial": serial, "name": "Служебный носитель", "reason": "Synthetic fixture", "expires_at": future(), "department": "Бухгалтерия"})
    assert r.status_code == 201, r.text
    elsewhere = "ELSEWHERE-" + uuid4().hex[:8]
    r = client.post("/api/v1/trusted-devices", json={"serial": elsewhere, "name": "Носитель другого отдела", "reason": "Synthetic fixture", "expires_at": future(), "department": "Отдел кадров"})
    assert r.status_code == 201, r.text
    p = published(client)
    audit = make_policy(client, channel="file", condition="any", mode="audit", location="removable")
    assert publish(client, audit).status_code == 200

    policies = {x["id"]: x for x in client.get("/api/v1/agents/policy", headers=headers).json()["policies"]}
    mine = policies[p["id"]]
    assert mine["mode"] == "block" and mine["location"] == "untrusted_removable" and mine["inspect_content"] is True
    assert serial in mine["trusted_serials"] and elsewhere not in mine["trusted_serials"]  # only what is trusted for this device
    assert "trusted_serials" not in policies[audit["id"]]

    # The agent says it can do it, and that the rule is in force as a quarantine: the device needs no attention.
    r = client.post("/api/v1/agents/heartbeat", headers=headers, json={
        "username": "LAB\\user", "agent_version": "0.6.0", "capabilities": ["file.audit", "removable.write.audit", "file.quarantine"],
        "policy_state": {p["id"]: {"version": p["version"], "status": "quarantine"}}})
    assert r.status_code == 200, r.text
    endpoint = client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()
    assert "file.quarantine" in endpoint["capabilities"] and endpoint["status"] == "active", endpoint


def test_what_happened_to_the_file_is_recorded_as_it_was(client):
    identity, headers, _ = make_agent(client)
    p = published(client)
    stick = "STICK-" + uuid4().hex[:8]
    iin = [{"id": "kz_iin", "count": 1}]

    taken = inspected(stick, "quarantined", iin, enforcement_mechanism="agent.removable.quarantine", quarantine_id=uuid4().hex, sha256="0" * 64,
                      blocked_by=[{"policy_id": p["id"], "version": p["version"]}])
    stayed = inspected(stick, "failed", iin, enforcement_mechanism="agent.removable.quarantine", enforcement_reason="file_in_use")
    claimed = inspected(stick, "quarantined", [])  # says "quarantined", but no blocking rule of this device matches
    r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [taken, stayed, claimed]})
    assert r.status_code == 200, r.text

    row = stored(client, identity, taken["event_id"])
    assert row["outcome"] == "blocked" and row["severity"] == "high", row
    assert [m["mode"] for m in row["matches"] if m["id"] == p["id"]] == ["block"]
    assert row["details"]["trusted"] is False and row["details"]["quarantine_id"] == taken["details"]["quarantine_id"]
    assert stored(client, identity, stayed["event_id"])["outcome"] == "failed"
    assert stored(client, identity, claimed["event_id"])["outcome"] == "unverified"
    incidents = [x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == p["id"] and x["endpoint_id"] == identity["endpoint_id"]]
    assert len(incidents) == 1, incidents

    # On a trusted medium the rule does not apply: a file there is only observed.
    trusted = "TRUSTED-" + uuid4().hex[:8]
    assert client.post("/api/v1/trusted-devices", json={"serial": trusted, "name": "Служебный", "reason": "Synthetic fixture", "expires_at": future(), "department": "Бухгалтерия"}).status_code == 201
    allowed = inspected(trusted, "audit", iin)
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [allowed]}).status_code == 200
    row = stored(client, identity, allowed["event_id"])
    assert row["outcome"] == "audit" and not [m for m in row["matches"] if m["id"] == p["id"]], row


def pfx():
    """A real PKCS#12 container with a throwaway key, as any tool would write it."""
    from datetime import datetime, timedelta, timezone

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import pkcs12
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "DLP contract test")])
    moment = datetime.now(timezone.utc)
    certificate = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
                   .not_valid_before(moment - timedelta(days=1)).not_valid_after(moment + timedelta(days=1)).sign(key, hashes.SHA256()))
    container = pkcs12.serialize_key_and_certificates(b"test", key, certificate, None, serialization.BestAvailableEncryption(b"synthetic"))
    return container, certificate.public_bytes(serialization.Encoding.DER)


def test_a_key_of_an_electronic_signature_is_known_by_its_bytes(client):
    identity, headers, _ = make_agent(client)
    watch = make_policy(client, name="Ключи ЭЦП: учёт " + uuid4().hex[:6], channel="file", condition="classifier", value="eds_key", mode="audit",
                        inspect_content=True, exceptions=["never-" + uuid4().hex])
    assert publish(client, watch).status_code == 200
    block = published(client, value="eds_key")
    container, certificate = pfx()

    # The check of a document in the console: the key is recognised although it is called a picture and has no text.
    r = client.post("/api/v1/inspection", files={"file": ("отпуск.jpg", container, "image/jpeg")})
    assert r.status_code == 200, r.text
    assert r.json()["status"] == "inspected" and r.json()["key_containers"] == ["pkcs12"], r.text
    assert watch["id"] in [m["id"] for m in r.json()["matches"]]
    # A certificate is public: it is not a key; an ordinary text is not one either.
    r = client.post("/api/v1/inspection", files={"file": ("сертификат.cer", certificate, "application/octet-stream")})
    assert r.status_code == 200 and r.json()["key_containers"] == [] and r.json()["status"] == "not_inspected", r.text
    r = client.post("/api/v1/inspection", files={"file": ("заметки.txt", "Обычный текст.".encode(), "text/plain")})
    assert r.status_code == 200 and r.json()["key_containers"] == [] and watch["id"] not in [m["id"] for m in r.json()["matches"]], r.text

    # From an agent: the key written to a stick and taken off it.
    taken = inspected("STICK-" + uuid4().hex[:8], "quarantined", [{"id": "eds_key", "count": 1}], key_containers=["pkcs12"], quarantine_id=uuid4().hex,
                      sha256="0" * 64, path="E:\отпуск.jpg")
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [taken]}).status_code == 200
    row = stored(client, identity, taken["event_id"])
    assert row["outcome"] == "blocked" and {watch["id"], block["id"]} <= {m["id"] for m in row["matches"]}, row


def test_a_file_refused_in_the_browser(client):
    """Files on their way to a site (web messengers, mail, cloud storage): the browser extension and the agent carry
    the block out; the server publishes the rule and records what happened."""
    identity, headers, _ = make_agent(client)
    # By content, the permission to read content is needed here as well.
    r = publish(client, make_policy(client, name="Браузер " + uuid4().hex[:6], channel="web", condition="classifier", value="kz_iin", mode="block",
                                    inspect_content=True, exceptions=["never-" + uuid4().hex]))
    assert r.status_code == 422 and "подтвердите" in r.json()["detail"], r.text
    rule = make_policy(client, name="ИИН в браузере " + uuid4().hex[:6], channel="web", condition="classifier", value="kz_iin", mode="block", inspect_content=True,
                       severity="high", exceptions=["never-" + uuid4().hex])
    assert client.post("/api/v1/policies/" + rule["id"] + "/review", json={"version": 1, "comment": "Условие и область действия проверены"}).status_code in (200, 201)
    assert publish(client, rule).status_code == 200
    mine = {p["id"]: p for p in client.get("/api/v1/agents/policy", headers=headers).json()["policies"]}
    assert mine[rule["id"]]["channel"] == "web" and mine[rule["id"]]["mode"] == "block"

    def upload(status, classifications, **more):
        details = {"filename": "удостак.pdf", "domain": "web.whatsapp.com", "how": "picker", "size": 262144, "inspection_status": "inspected",
                   "classifications": classifications, "key_containers": [], "local_rule_matches": [], "enforcement_status": status,
                   "enforcement_mechanism": "browser.extension"} | more
        return {"event_id": str(uuid4()), "event_type": "web.upload", "occurred_at": now(), "details": details}

    refused = upload("blocked", [{"id": "kz_iin", "count": 1}], blocked_by=[{"policy_id": rule["id"], "version": 1}])
    claimed = upload("blocked", [])  # "blocked" without a rule of this device that matches
    passed = upload("audit", [])
    assert client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [refused, claimed, passed]}).status_code == 200
    row = stored(client, identity, refused["event_id"])
    assert row["outcome"] == "blocked" and row["severity"] == "high" and rule["id"] in [m["id"] for m in row["matches"]], row
    assert row["details"]["domain"] == "web.whatsapp.com"
    assert stored(client, identity, claimed["event_id"])["outcome"] == "unverified"
    assert stored(client, identity, passed["event_id"])["outcome"] == "audit"
    assert [i for i in client.get("/api/v1/incidents").json() if i["policy_id"] == rule["id"] and i["endpoint_id"] == identity["endpoint_id"]]

    # The computer says whether a browser on it has the extension: without it the rule cannot be kept there.
    for status, expected in (("no_browser_extension", "attention"), ("browser", "active")):
        r = client.post("/api/v1/agents/heartbeat", headers=headers, json={
            "username": "LAB\\user", "agent_version": "0.6.0", "capabilities": ["file.audit", "web.upload"] if status == "browser" else ["file.audit"],
            "policy_state": {rule["id"]: {"version": 1, "status": status}}})
        assert r.status_code == 200, r.text
        endpoint = client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()
        assert endpoint["status"] == expected and ("web.upload" in endpoint["capabilities"]) == (status == "browser"), endpoint


def test_content_taken_off_the_clipboard_for_the_application_of_an_ai_service(client):
    """WB-05: the desktop applications of AI services are no pages of a browser. The agent takes what is about to be
    pasted into them off the clipboard; the rule is the one for the sites of the AI services, and the event names the
    application and the clipboard as what stopped the content."""
    department = "ИИ " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    rule = make_policy(client, name="ИИН в ИИ-сервисах " + uuid4().hex[:6], channel="web", condition="classifier", value="kz_iin", mode="block",
                       inspect_content=True, severity="high", department=department, sites=["category:ai"])
    assert client.post("/api/v1/policies/" + rule["id"] + "/review", json={"version": 1, "comment": "Условие и область действия проверены"}).status_code in (200, 201)
    assert publish(client, rule).status_code == 200
    mine = {p["id"]: p for p in client.get("/api/v1/agents/policy", headers=headers).json()["policies"]}
    assert "chatgpt.com" in mine[rule["id"]]["site_domains"] and "claude.ai" in mine[rule["id"]]["site_domains"], mine[rule["id"]]

    def pasted(event_type, domain, status, mechanism="agent.clipboard", **more):
        details = {"domain": domain, "how": "clipboard", "application": "chatgpt", "application_name": "ChatGPT", "size": 64, "inspection_status": "inspected",
                   "classifications": [{"id": "kz_iin", "count": 1}], "key_containers": [], "local_rule_matches": [], "enforcement_status": status,
                   "enforcement_mechanism": mechanism, "blocked_by": [{"policy_id": rule["id"], "version": 1}]} | more
        return {"event_id": str(uuid4()), "event_type": event_type, "occurred_at": now(), "details": details}

    text = pasted("web.message", "chatgpt.com", "blocked", subject="", recipients=[], recipients_count=0)
    file = pasted("web.upload", "chatgpt.com", "blocked", filename="список.xlsx")
    picture = pasted("web.upload", "claude.ai", "blocked", filename="clipboard.bmp", how="clipboard_image", application="claude", application_name="Claude")
    elsewhere = pasted("web.message", "cursor.example", "blocked", subject="", recipients=[])  # a program whose site is no AI service
    invented = pasted("web.message", "chatgpt.com", "blocked", mechanism="agent.something", subject="", recipients=[])
    r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [text, file, picture, elsewhere, invented]})
    assert r.status_code == 200, r.text
    for event in (text, file, picture):
        row = stored(client, identity, event["event_id"])
        assert row["outcome"] == "blocked" and row["severity"] == "high" and rule["id"] in [m["id"] for m in row["matches"]], row
        assert row["details"]["enforcement_mechanism"] == "agent.clipboard" and row["details"]["application"] in ("chatgpt", "claude"), row
    # "blocked" where no rule of this device matches, or by a mechanism the server does not know, is not taken on trust.
    assert stored(client, identity, elsewhere["event_id"])["outcome"] == "unverified"
    assert stored(client, identity, invented["event_id"])["outcome"] == "unverified"
    assert [i for i in client.get("/api/v1/incidents").json() if i["policy_id"] == rule["id"] and i["endpoint_id"] == identity["endpoint_id"]]

    # The agent says it watches the clipboard for the AI applications; the applications are named in rules for programs.
    r = client.post("/api/v1/agents/heartbeat", headers=headers, json={
        "username": "LAB\\user", "agent_version": "0.9.3", "capabilities": ["file.audit", "clipboard.ai"], "policy_state": {rule["id"]: {"version": 1, "status": "no_browser_extension"}}})
    assert r.status_code == 200, r.text
    assert "clipboard.ai" in client.get("/api/v1/endpoints/" + identity["endpoint_id"]).json()["capabilities"]
    programs = make_policy(client, name="ИИ-приложения " + uuid4().hex[:6], channel="app", condition="application", value="ChatGPT, claude,copilot", mode="audit",
                           severity="low", department=department)
    assert programs["value"] == "chatgpt,claude,copilot", programs


def test_a_letter_refused_in_web_mail(client):
    """A letter sent from web mail: the agent reads its subject and text before it leaves the browser. The rules of the
    channel «web» decide it by content only (a rule on «any file» is about files), and an exception spares a letter
    only when it spares every recipient."""
    department = "Почта " + uuid4().hex[:6]
    identity, headers, _ = make_agent(client, department=department)
    rule = make_policy(client, name="ИИН наружу " + uuid4().hex[:6], channel="web", condition="classifier", value="kz_iin", mode="block",
                       inspect_content=True, severity="high", department=department, exceptions=["@kaztbu.edu.kz"])
    tally = make_policy(client, name="Учёт отправок " + uuid4().hex[:6], channel="web", condition="any", value="", mode="audit", severity="low",
                        department=department, exceptions=["never-" + uuid4().hex])
    for p in (rule, tally):
        r = client.post("/api/v1/policies/" + p["id"] + "/review", json={"version": 1, "comment": "Условие и область действия проверены"})
        assert r.status_code in (200, 201), r.text
        assert publish(client, p).status_code == 200

    def letter(recipients, classifications, status, **more):
        details = {"subject": "Список группы", "domain": "mail.kaztbu.edu.kz", "how": "send", "recipients": recipients, "recipients_count": len(recipients),
                   "forwarded": False, "size": 2048, "inspection_status": "inspected", "classifications": classifications, "key_containers": [],
                   "local_rule_matches": [], "enforcement_status": status, "enforcement_mechanism": "browser.extension"} | more
        return {"event_id": str(uuid4()), "event_type": "web.message", "occurred_at": now(), "details": details}

    outside = letter(["dean@kaztbu.edu.kz", "someone@gmail.com"], [{"id": "kz_iin", "count": 2}], "blocked", blocked_by=[{"policy_id": rule["id"], "version": 1}])
    inside = letter(["dean@kaztbu.edu.kz", "hr@kaztbu.edu.kz"], [{"id": "kz_iin", "count": 2}], "audit")
    # The list was cut (too many recipients): an exception must not spare it, even though every address it shows is inside.
    cut = letter(["dean@kaztbu.edu.kz"], [{"id": "kz_iin", "count": 2}], "blocked", recipients_truncated=True, blocked_by=[{"policy_id": rule["id"], "version": 1}])
    clean = letter(["someone@gmail.com"], [], "audit")
    attached = {"event_id": str(uuid4()), "event_type": "web.upload", "occurred_at": now(), "details": {
        "filename": "заметка.txt", "domain": "mail.kaztbu.edu.kz", "how": "picker", "size": 10, "inspection_status": "inspected", "classifications": [],
        "key_containers": [], "local_rule_matches": [], "enforcement_status": "audit", "enforcement_mechanism": "browser.extension"}}
    r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": [outside, inside, cut, clean, attached]})
    assert r.status_code == 200, r.text

    ours = {rule["id"], tally["id"]}
    row = stored(client, identity, outside["event_id"])
    assert row["outcome"] == "blocked" and row["severity"] == "high" and {m["id"] for m in row["matches"]} & ours == {rule["id"]}, row
    assert row["details"]["recipients"] == ["dean@kaztbu.edu.kz", "someone@gmail.com"] and row["details"]["subject"] == "Список группы", row
    row = stored(client, identity, inside["event_id"])
    assert row["outcome"] == "audit" and not {m["id"] for m in row["matches"]} & ours, row
    row = stored(client, identity, cut["event_id"])
    assert row["outcome"] == "blocked" and rule["id"] in {m["id"] for m in row["matches"]}, row
    assert not {m["id"] for m in stored(client, identity, clean["event_id"])["matches"]} & ours
    assert tally["id"] in {m["id"] for m in stored(client, identity, attached["event_id"])["matches"]}
    incidents = [i for i in client.get("/api/v1/incidents").json() if i["policy_id"] == rule["id"]]
    assert len(incidents) == 1 and incidents[0]["endpoint_id"] == identity["endpoint_id"], incidents
