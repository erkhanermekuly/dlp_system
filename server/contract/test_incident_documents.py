"""The official act about an incident: made at once, registered with its number and SHA-256, mailed to the information
security officer as a PDF attachment, checked for authenticity by its file; the mail server set in the console. The
journal of events and incidents: a line per incident, the code of its review, the journal as a document."""

import email
import email.policy
import io
import socketserver
import threading
import time

from test_registry import department, publish, send
from test_system import audited, client, make_agent  # noqa: F401


class SMTP(socketserver.StreamRequestHandler):
    """Minimal SMTP conversation without STARTTLS or AUTH; keeps each DATA payload."""

    def handle(self):
        self.wfile.write(b"220 fake ESMTP\r\n")
        body = None
        for line in self.rfile:
            if body is not None:
                if line == b".\r\n":
                    self.server.messages.append(b"".join(body))
                    body = None
                    self.wfile.write(b"250 stored\r\n")
                else:
                    body.append(line[1:] if line.startswith(b"..") else line)
            elif line[:4].upper() == b"DATA":
                body = []
                self.wfile.write(b"354 go ahead\r\n")
            elif line[:4].upper() == b"QUIT":
                self.wfile.write(b"221 bye\r\n")
                break
            else:
                self.wfile.write(b"250 ok\r\n")


def smtp_server():
    server = socketserver.ThreadingTCPServer(("127.0.0.1", 0), SMTP)
    server.messages = []
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


def wait(probe, timeout=20):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        found = probe()
        if found:
            return found
        time.sleep(0.2)
    raise AssertionError("timed out")


def pdf_text(data):
    from pypdf import PdfReader

    return "\n".join(page.extract_text() for page in PdfReader(io.BytesIO(data)).pages)


def test_every_incident_gets_its_official_act_mailed_to_the_officer(client):
    server = smtp_server()
    saved_documents = client.get("/api/v1/settings/incident-documents").json()
    saved_mail = client.get("/api/v1/settings/mail-server").json()
    try:
        # The mail server is set in the console (the environment of the test server names none).
        r = client.put("/api/v1/settings/mail-server", json={"host": "127.0.0.1", "port": server.server_address[1], "from": "dlp@kaztbu.edu.kz",
                                                             "username": "", "password": "Mail-Secret-123", "starttls": False,
                                                             "recipients": ["ib.specialist@kaztbu.edu.kz"], "minimum_severity": "high"})
        assert r.status_code == 200, r.text
        assert r.json()["password_set"] is True and "Mail-Secret-123" not in r.text and "password_sealed" not in r.text
        assert audited("settings.mail_server_changed", "") >= 1
        r = client.put("/api/v1/settings/incident-documents", json=saved_documents | {"enabled": True, "minimum_severity": "low", "recipients": [],
                                                                                     "organization": "Казахский университет технологии и бизнеса",
                                                                                     "unit": "Служба информационной безопасности", "city": "г. Астана",
                                                                                     "head": "Сериков А. Б.", "specialist": "Ахметова Д. К.",
                                                                                     "regulation_number": "214-ОД", "regulation_date": "12.09.2026 г.",
                                                                                     "utc_offset_hours": 5})
        assert r.status_code == 200, r.text

        # A medium-severity incident: below the threshold of plain warnings, still an act (every incident gets one).
        dept = department()
        identity, headers, _ = make_agent(client, dept)
        policy = publish(client, channel="usb", condition="any", department=dept, severity="medium", name="Носители в " + dept)
        secret_serial = "SECRET-SERIAL-" + dept
        send(client, headers, "usb.volume_connected", {"serial": secret_serial, "path": "E:\\"})
        incident = next(x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == policy["id"])
        document = wait(lambda: next((d for d in client.get("/api/v1/incident-documents", params={"incident_id": incident["id"]}).json()["items"]
                                      if d["mail_status"] == "sent"), None))
        assert document["number"].startswith("DLP-А-") and len(document["sha256"]) == 64 and document["mailed_to"] == ["ib.specialist@kaztbu.edu.kz"]
        assert document["incident_number"] == incident["number"] and document["created_by"] == "system"
        assert audited("incident.document_issued", incident["id"]) == 1

        # One letter: the act replaces the plain warning; the PDF is attached and is the registered act.
        assert len(server.messages) == 1, len(server.messages)
        letter = email.message_from_bytes(server.messages[0], policy=email.policy.default)
        assert document["number"] in letter["Subject"] and incident["number"] in letter["Subject"] and letter["To"] == "ib.specialist@kaztbu.edu.kz"
        body = letter.get_body(preferencelist=("plain",)).get_content()
        assert document["sha256"] in body and "не подтверждает утечку" in body
        files = [part for part in letter.iter_attachments()]
        assert len(files) == 1 and files[0].get_content_type() == "application/pdf" and files[0].get_filename().endswith(".pdf")
        data = files[0].get_content()
        assert data.startswith(b"%PDF")
        # The form of the university «Акт о выявлении и рассмотрении события DLP-системы»: its head, its parts, what
        # the system wrote into them (the line of the journal the act stands on among it), the appendices and the
        # signatures.
        text = " ".join(pdf_text(data).split())
        line = client.get(f"/api/v1/incidents/{incident['id']}/journal").json()
        for expected in ("КАЗАХСКИЙ УНИВЕРСИТЕТ ТЕХНОЛОГИИ И БИЗНЕСА", "г. Астана", "АКТ № " + document["number"],
                         "о выявлении и рассмотрении события DLP-системы", "1. Основание",
                         f"в Журнале учёта событий и инцидентов DLP-системы под № {line['number']} от ", "приказом Ректора № 214-ОД от 12.09.2026 г.",
                         "2. Состав комиссии", "Роль в комиссии ФИО Должность, подразделение", "Председатель (руководитель подразделения работника)",
                         "3. Сведения о событии", "Реквизит Значение", "Инцидент " + incident["number"], "«Носители в " + dept + "»",
                         "Уровень: средний", "Съёмный носитель", "Подразделение: " + dept, "4. Установленные обстоятельства",
                         "5. Объяснение работника", "6. Принятые и предлагаемые меры", "Мера Исполнитель Дата исполнения",
                         "Приложения: 1. Выгрузка из DLP-системы на 1 л. 2. Объяснение работника на ___ л.", "Председатель комиссии",
                         "Ахметова Д. К.", "С актом ознакомлен(а), экземпляр получил(а):", "Работник", "Приложение 1", "ВЫГРУЗКА ИЗ DLP-СИСТЕМЫ",
                         "Подключён съёмный носитель", "Акт направлен специалисту по ИБ электронной почтой: ib.specialist@kaztbu.edu.kz", "SHA-256"):
            assert expected in text, expected
        assert "ДЦРИТ" not in text
        # The medium is named by its serial number (a long one is carried over to the next line of its cell).
        assert "серийныйномер" + secret_serial in "".join(text.split())
        # Set in Times New Roman, or in Tinos where the server has none; not in the font of the reports.
        assert (b"timesnewroman" in data.lower() or b"tinos" in data.lower()) and b"roboto" not in data.lower()

        # The copy from the journal is the same file; a changed copy is not authentic.
        copy = client.get(f"/api/v1/incident-documents/{document['id']}/file")
        assert copy.status_code == 200 and copy.content == data and copy.headers["content-type"].startswith("application/pdf")
        assert audited("incident.document_downloaded", incident["id"]) >= 1
        found = client.post("/api/v1/incident-documents/verify", files={"file": ("act.pdf", data, "application/pdf")}).json()
        assert found["found"] is True and found["document"]["number"] == document["number"]
        forged = client.post("/api/v1/incident-documents/verify", files={"file": ("act.pdf", data + b"\n%forged", "application/pdf")}).json()
        assert forged["found"] is False

        # The officer makes another act after the investigation and sends it; the numbers go on.
        again = client.post(f"/api/v1/incidents/{incident['id']}/documents", json={"send": True})
        assert again.status_code == 201, again.text
        second = again.json()
        assert second["number"] != document["number"] and second["created_by"] == "admin"
        wait(lambda: len(server.messages) == 2)
        assert int(second["number"].split("/")[1]) > int(document["number"].split("/")[1])

        # Switched off: the next incident gets no act, and the plain warning of a high one comes back.
        assert client.put("/api/v1/settings/incident-documents", json=saved_documents | {"enabled": False}).status_code == 200
        quiet = department()
        _, quiet_headers, _ = make_agent(client, quiet)
        loud = publish(client, channel="usb", condition="any", department=quiet, severity="high")
        send(client, quiet_headers, "usb.volume_connected", {"serial": "Q-" + quiet})
        wait(lambda: len(server.messages) == 3)
        plain = email.message_from_bytes(server.messages[2], policy=email.policy.default)
        assert not plain.is_multipart() and "не подтверждает утечку" in plain.get_content()
        loud_incident = next(x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == loud["id"])
        assert client.get("/api/v1/incident-documents", params={"incident_id": loud_incident["id"]}).json()["items"] == []

        # The test letter: delivered at once; an unreachable server is told in words.
        assert client.post("/api/v1/settings/mail-server/test", json={"to": "check@kaztbu.edu.kz"}).json() == {"sent": True}
        assert client.put("/api/v1/settings/mail-server", json={"host": "127.0.0.1", "port": 1, "from": "dlp@kaztbu.edu.kz", "starttls": False,
                                                               "recipients": ["ib.specialist@kaztbu.edu.kz"], "minimum_severity": "high"}).status_code == 200
        failed = client.post("/api/v1/settings/mail-server/test", json={"to": "check@kaztbu.edu.kz"}).json()
        assert failed["sent"] is False and "не отвечает" in failed["error"], failed
        # The password stays when it is not given again.
        assert client.get("/api/v1/settings/mail-server").json()["password_set"] is True
    finally:
        client.put("/api/v1/settings/mail-server", json={"host": "", "port": 587, "from": "", "starttls": True, "recipients": [], "minimum_severity": "high",
                                                         "clear_password": True})
        client.put("/api/v1/settings/incident-documents", json=saved_documents)
        server.shutdown()
        server.server_close()
    assert saved_mail["environment"] is False


def test_every_incident_is_a_line_of_the_journal_and_its_review_gives_the_code(client):
    def incident_of(serial):
        dept = department()
        _, headers, _ = make_agent(client, dept)
        policy = publish(client, channel="usb", condition="any", department=dept, severity="medium", name="Журнал " + dept)
        send(client, headers, "usb.volume_connected", {"serial": serial + dept, "path": "E:\\"})
        return next(x for x in client.get("/api/v1/incidents").json() if x["policy_id"] == policy["id"])

    def line_of(incident):
        r = client.get(f"/api/v1/incidents/{incident['id']}/journal")
        assert r.status_code == 200, r.text
        return r.json()

    # A line per incident, numbered within the year in the order the incidents were registered.
    first, second, third = incident_of("J1-"), incident_of("J2-"), incident_of("J3-")
    lines = [line_of(first), line_of(second), line_of(third)]
    assert lines[0]["number"] >= 1 and lines[0]["year"] >= 2026 and lines[0]["code"] == "" and lines[0]["letter"] == ""
    assert lines[0]["number"] < lines[1]["number"] < lines[2]["number"]
    assert line_of(first)["number"] == lines[0]["number"], "the number of a line does not change"
    assert client.get("/api/v1/incidents/no-such-incident/journal").status_code == 404

    # Both a breach without transfer and an incident with transfer can have a registered notification.
    address = f"/api/v1/incidents/{first['id']}/journal"
    for wrong in ({"code": "false"}, {"code": "violation", "notice_date": "2026-02-30"}, {"code": "incident", "notice_date": "27.11.2026"},
                  {"code": "", "notice_number": "01-15/342"}):
        assert client.put(address, json=wrong).status_code == 422, wrong
    r = client.put(address, json={"code": "incident", "notice_date": "2026-11-27", "notice_number": "01-15/342"})
    assert r.status_code == 200, r.text
    assert r.json()["letter"] == "И" and r.json()["code"] == "incident" and r.json()["notice_number"] == "01-15/342"
    assert audited("incident.review_recorded", first["id"]) == 1
    r = client.put(f"/api/v1/incidents/{second['id']}/journal", json={"code": "violation", "notice_date": "2026-11-28", "notice_number": "01-15/343"})
    assert r.status_code == 200 and r.json()["letter"] == "Н" and r.json()["notice_number"] == "01-15/343", r.text

    # A false positive is «Л» by the state of the incident, and takes no other code.
    r = client.post(f"/api/v1/incidents/{third['id']}/actions", json={"status": "false_positive", "comment": "Учебный носитель кафедры"})
    assert r.status_code == 200, r.text
    assert line_of(third)["letter"] == "Л" and line_of(third)["code"] == "false_positive"
    assert client.put(f"/api/v1/incidents/{third['id']}/journal", json={"code": "incident"}).status_code == 422

    # An act made now stands on the line of the journal and names the code of the review.
    act = client.post(f"/api/v1/incidents/{third['id']}/documents", json={"send": False})
    assert act.status_code == 201, act.text
    data = client.get(f"/api/v1/incident-documents/{act.json()['id']}/file").content
    text = " ".join(pdf_text(data).split())
    assert f"под № {lines[2]['number']} от " in text and "код итога рассмотрения по журналу — «Л»" in text, text[:600]

    # The journal of the year as a document on the form of the university: its requisites, its lines, its codes.
    r = client.get("/api/v1/incident-journal.pdf")
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and r.headers["content-type"].startswith("application/pdf"), r.text[:200]
    text = " ".join(pdf_text(r.content).split())
    for expected in ("КАЗАХСКИЙ УНИВЕРСИТЕТ ТЕХНОЛОГИИ И БИЗНЕСА", "ЖУРНАЛ", "учёта событий и инцидентов DLP-системы", "Выписка № DLP-Ж-",
                     "Реквизит Значение", "Начат", "Окончен", "Ответственный за ведение (ФИО, должность)", "Индекс дела по номенклатуре", "Срок хранения",
                     "Таблица регистрации", "Коды итога рассмотрения", "Ложное срабатывание", "Инцидент: информация фактически передана третьим лицам",
                     first["number"], second["number"], third["number"], "27.11.2026", "01-15/342", "28.11.2026", "01-15/343",
                     "Не составляется", "не направляется", "Всего записей:"):
        assert expected in text, expected
    # The rubric gives the ordinary rule for false positives. An act that was actually registered remains in the journal.
    assert act.json()["number"] in "".join(text.split())
    assert audited("report.exported", "incident-journal.pdf") >= 1
    found = client.post("/api/v1/incident-documents/verify", files={"file": ("journal.pdf", r.content, "application/pdf")}).json()
    assert found["found"] is True and found["issued"]["number"].startswith("DLP-Ж-"), found
    assert client.get("/api/v1/incident-journal.pdf", params={"year": 1999}).status_code == 422


def test_settings_of_the_acts_are_checked(client):
    base = client.get("/api/v1/settings/incident-documents").json()
    assert base["enabled"] is True and base["minimum_severity"] == "low" and base["utc_offset_hours"] == 5
    for wrong in ({"recipients": ["not an address"]}, {"minimum_severity": "urgent"}, {"organization": ""}, {"utc_offset_hours": 20},
                  {"regulation_number": "№" * 51}, {"journal_retention": "x" * 101}):
        assert client.put("/api/v1/settings/incident-documents", json=base | wrong).status_code == 422, wrong
    for wrong in ({"host": "mail server!", "from": "dlp@kaztbu.edu.kz"}, {"host": "mail.kaztbu.edu.kz", "from": "nobody"}, {"host": "mail.kaztbu.edu.kz", "from": "dlp@kaztbu.edu.kz", "port": 0}):
        body = {"port": 587, "starttls": True, "recipients": [], "minimum_severity": "high"} | wrong
        assert client.put("/api/v1/settings/mail-server", json=body).status_code == 422, wrong


def test_the_officer_sets_up_their_own_mail_and_the_letters_come_to_it(client):
    """The security officer names their own mailbox: without other recipients the letters go to it alone."""
    r = client.put("/api/v1/settings/mail-server", json={"host": "127.0.0.1", "port": 1, "from": "ib.officer@kaztbu.edu.kz", "username": "ib.officer@kaztbu.edu.kz",
                                                         "password": "Officer-Mail-1", "starttls": False, "recipients": [], "minimum_severity": "high"})
    try:
        assert r.status_code == 200, r.text
        assert r.json()["recipients"] == ["ib.officer@kaztbu.edu.kz"] and r.json()["password_set"] is True
        # The test letter goes to the officer's own address; an unreachable server is told in words.
        failed = client.post("/api/v1/settings/mail-server/test", json={"to": "ib.officer@kaztbu.edu.kz"}).json()
        assert failed["sent"] is False and "не отвечает" in failed["error"], failed
    finally:
        client.put("/api/v1/settings/mail-server", json={"host": "", "port": 587, "from": "", "starttls": True, "recipients": [], "minimum_severity": "high",
                                                         "clear_password": True})


def test_the_mail_service_names_its_encryption_and_may_need_no_login(client):
    """«Почтовые сервисы»: the setting keeps which service the officer picked and how the connection is encrypted; a mail
    server that trusts the DLP server by its address takes the letters without a login."""
    server = smtp_server()
    base = {"recipients": ["ib.specialist@kaztbu.edu.kz"], "minimum_severity": "high"}
    try:
        # A setting saved before the encryption could be named: port 465 is encrypted from its first byte.
        r = client.put("/api/v1/settings/mail-server", json=base | {"host": "smtp.yandex.ru", "port": 465, "from": "ib@yandex.ru", "starttls": False})
        assert r.status_code == 200 and (r.json()["security"], r.json()["starttls"], r.json()["service"]) == ("tls", False, ""), r.text
        # A service of the console: its name is kept, the encryption is the one named.
        r = client.put("/api/v1/settings/mail-server", json=base | {"host": "smtp.gmail.com", "port": 587, "from": "ib.officer@gmail.com", "username": "ib.officer@gmail.com",
                                                                     "password": "abcd efgh ijkl mnop", "security": "starttls", "starttls": False, "service": "google"})
        assert r.status_code == 200, r.text
        assert (r.json()["security"], r.json()["starttls"], r.json()["service"], r.json()["password_set"]) == ("starttls", True, "google", True)
        assert client.get("/api/v1/settings/mail-server").json()["service"] == "google"
        for wrong in ({"security": "ssl"}, {"service": "Google Workspace!"}):
            body = base | {"host": "smtp.gmail.com", "port": 587, "from": "ib.officer@gmail.com", "security": "starttls"} | wrong
            assert client.put("/api/v1/settings/mail-server", json=body).status_code == 422, wrong
        # No login: the mail server of the organisation takes the letter of the DLP server by its address.
        r = client.put("/api/v1/settings/mail-server", json=base | {"host": "127.0.0.1", "port": server.server_address[1], "from": "dlp@kaztbu.edu.kz", "username": "",
                                                                     "security": "none", "service": "own", "clear_password": True})
        assert r.status_code == 200 and (r.json()["username"], r.json()["password_set"], r.json()["security"], r.json()["service"]) == ("", False, "none", "own"), r.text
        assert client.post("/api/v1/settings/mail-server/test", json={"to": "check@kaztbu.edu.kz"}).json() == {"sent": True}
        letter = email.message_from_bytes(wait(lambda: server.messages)[0], policy=email.policy.default)
        assert letter["To"] == "check@kaztbu.edu.kz" and letter["From"] == "dlp@kaztbu.edu.kz"
        # Removing the server forgets the service.
        r = client.put("/api/v1/settings/mail-server", json={"host": "", "port": 587, "from": "", "recipients": [], "minimum_severity": "high", "service": "own", "clear_password": True})
        assert r.status_code == 200 and r.json()["service"] == "" and r.json()["password_set"] is False
    finally:
        client.put("/api/v1/settings/mail-server", json={"host": "", "port": 587, "from": "", "starttls": True, "recipients": [], "minimum_severity": "high",
                                                         "clear_password": True})
        server.shutdown()
        server.server_close()
