from app.collectors import parse_line


def test_squid_minimizes_url_and_does_not_claim_upload():
    line = "1794294000.123 10 192.0.2.1 TCP_MISS/200 125 POST https://example.invalid/private?token=secret - DIRECT/192.0.2.2 text/plain"
    event = parse_line("squid", line, "stable-source-offset")
    assert event["event_type"] == "web.request_observed"
    assert event["details"]["domain"] == "example.invalid"
    assert "token" not in str(event) and "private" not in str(event)
    assert event["event_id"] == parse_line("squid", line, "stable-source-offset")["event_id"]
    assert event["details"]["enforcement_status"] == "audit"


def test_mail_adapter_does_not_store_recipient_or_body():
    import json

    line = json.dumps(
        {
            "timestamp": "2026-11-10T07:00:00Z",
            "message": "host postfix/smtp[42]: ABC123: to=<person@example.invalid>, relay=smtp, delay=1, status=sent (250 OK)",
        }
    )
    event = parse_line("postfix-json", line, "mail-source-offset")
    assert event["details"]["domain"] == "example.invalid" and "person" not in str(event)
    assert event["details"]["delivery_status"] == "sent"


def test_json_adapter_cannot_claim_blocking():
    import json

    event = parse_line(
        "jsonl",
        json.dumps(
            {
                "event_type": "print.job_observed",
                "occurred_at": "2026-11-10T07:00:00Z",
                "details": {"enforcement_status": "blocked"},
            }
        ),
        "print-source-offset",
    )
    assert event["details"]["enforcement_status"] == "audit"
