"""Printing (ТЗ 2.1, PR-01): the agent reads the journal of the print service and sends every printed document; the
server keeps who, which computer, the document, the printer, the time and the pages, and judges it by the rules of
the channel «print»."""
from datetime import datetime, timezone
from uuid import uuid4

from test_system import client, make_agent, make_policy  # noqa: F401


def printed(document, printer, pages):
    return {
        "event_id": str(uuid4()),
        "event_type": "print.document",
        "occurred_at": datetime.now(timezone.utc).isoformat(),
        "username": "KAZTBU\\ivanov",
        "details": {"document": document, "filename": document, "printer": printer, "port": "IP_10.1.2.3", "pages": pages, "size": 123456,
                    "owner": "ivanov", "client": "BUH-01", "job_id": "12", "printed_at": "2026-11-18T06:40:12.1234567Z", "journal_record": 42},
    }


def test_printed_documents_are_kept_and_judged_by_print_rules(client):
    agent, headers, _ = make_agent(client)
    word = "Ведомость-" + uuid4().hex[:6]
    by_word = make_policy(client, name="Печать ведомостей " + uuid4().hex[:4], channel="print", condition="keyword", value=word, severity="high")
    every = make_policy(client, name="Любая печать " + uuid4().hex[:4], channel="print", condition="any", severity="low", create_incident=False,
                        exceptions=["принтер ректората"])
    for policy in (by_word, every):
        assert client.post("/api/v1/policies/" + policy["id"] + "/status", json={"status": "active"}).status_code == 200
    events = [printed(f"Microsoft Excel - {word}.xlsx", "HP LaserJet (бухгалтерия)", 3), printed("Приказ.pdf", "Принтер ректората", 1)]
    r = client.post("/api/v1/agents/events:batch", headers=headers, json={"events": events})
    assert r.status_code == 200, r.text

    found = client.get("/api/v1/events", params={"channel": "print", "endpoint_id": agent["endpoint_id"]}).json()
    items = found["items"] if isinstance(found, dict) else found
    by_document = {e["details"]["document"]: e for e in items}
    assert set(by_document) == {f"Microsoft Excel - {word}.xlsx", "Приказ.pdf"}
    ledger = by_document[f"Microsoft Excel - {word}.xlsx"]
    # Who, which computer, the document, the printer, the time and the pages.
    assert ledger["username"] == "KAZTBU\\ivanov" and ledger["endpoint_id"] == agent["endpoint_id"] and ledger["occurred_at"]
    assert (ledger["details"]["printer"], ledger["details"]["pages"]) == ("HP LaserJet (бухгалтерия)", 3)
    matched = {m["id"] for m in ledger["matches"]}
    assert matched == {by_word["id"], every["id"]}, ledger["matches"]
    # The printer of the rectorate is an exception of the rule on any print, and the order is no ledger.
    assert by_document["Приказ.pdf"]["matches"] == []
    # A print that matched a rule with an incident opens one.
    incidents = [i for i in client.get("/api/v1/incidents").json() if i["policy_id"] == by_word["id"]]
    assert len(incidents) == 1
