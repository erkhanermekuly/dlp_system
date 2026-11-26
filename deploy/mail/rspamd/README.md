# University DLP on the mail server (Stalwart → rspamd)

> **State (24.11.2026).** The module asks the DLP server about every outbound letter; the IB specialist decides in the
> DLP console (**Почта**: held letters, checked letters, rules; mail servers are connected in **Почтовые сервисы**). Verified against a real rspamd 3.8.1 and
> a Linux build of `dlp-server` on a test stand; **not deployed on `mail.kaztbu.edu.kz`**: the filter there stays
> turned off (owner's decision of 16.11.2026) until the owner says to turn it on. The DLP server must first be
> reachable from the mail server over HTTPS.

The university mail server (`mail.kaztbu.edu.kz`) is **Stalwart Mail Server** with **rspamd** on the SMTP DATA stage
(milter). Every letter a university user sends passes through rspamd. `dlp.lua` sends the letter to the DLP server and
does what it answers:

| Answer of the DLP server | What the mail server does | Who decided |
|---|---|---|
| `accept` | the letter goes | no rule, or rules in Audit/Alert |
| `reject` | SMTP 5xx with the reason (the sender sees it) | a rule of the channel «Электронная почта» in **Block** |
| `hold` | SMTP 5xx «задержано … номер MAIL-…»; the DLP server keeps the letter | a rule in **Approval** |

A held letter waits in **Почта → Задержанные письма**. The officer opens it (with a reason, audited), then lets it go or
refuses it. A letter let go is sent by the DLP server itself through the relay (below) with the header
`X-University-DLP-Release`, which the check recognises: it is not held again. A letter nobody decided about within the
hold time of the mail server (72 h by default) is refused for good. The sender is told of each decision when the DLP
server can send mail (`DLP_SMTP_*`).

The DLP server reads the subject, the text of every part (plain, HTML, any charset) and **every attachment** with its
own reader of documents: archives, PDF, Office, scans with OCR, containers of EDS keys, forwarded letters. Each letter
and each attachment is an event (channel «Электронная почта»), matches open incidents. The text of letters is never
stored; a held letter is kept encrypted with the key of the evidence until 30 days after the decision
(`DLP_MAIL_HELD_KEEP_DAYS`).

An ИИН counts **by its shape** in letters (owner's decision of 16.11.2026): twelve digits with a date of birth and the
century/sex digit, whatever the control digit — the control digit is computed from the other eleven, so a changed last
digit hides nothing (`060613555222`, `060613 555221`, `0606-1355-5221`). A БИН never has that shape.

## Files

- `dlp.lua` — the rspamd module. Settings at the top (`DLP`): the address of the check, the token file, the timeout,
  what to do when the DLP server does not answer (`unreachable`: `local` — the built-in detectors refuse the letters
  with ИИН, удостоверение, IBAN, карта, пароли/ключи, гриф; `open` — the letter goes; `tempfail` — the sender's mail
  program retries later), and `enforce` (false = the DLP server only records what it would do).
- `dlp_selftest.lua` — runs the vectors of the built-in detectors without touching mail.

Symbols: `KZ_DLP_OUTBOUND` (refused or held, with the findings), `KZ_DLP_MARKERS` (findings, the letter goes),
`KZ_DLP_UNREACHABLE` (the DLP server did not answer). The send-time check of Xatbox (`~/university-dlp/` on the
mail server) refuses a letter when rspamd says `reject` with `KZ_DLP_OUTBOUND`: it works with this module unchanged.
Note: that check sends a probe of the subject and the text only; the attachments are checked when the delivery scans
the whole letter. To hold letters with attachments at send time, the probe must carry the whole letter.

## Connecting a mail server

1. **DLP console → Почтовые сервисы → Проверка писем → Подключить почтовый сервер.** Name it (e.g. `mail.kaztbu.edu.kz`). Leave
   «Блокировать и задерживать письма сразу» off for a pilot: every letter goes, the events show what would have
   happened. The console shows the token **once**.
2. On the mail server, write the token to the token file, readable by the rspamd user of the container only
   (`deploy/rspamd/local.d` is mounted at `/etc/rspamd/local.d`):
   ```sh
   printf '%s\n' 'dlpmail_…' > deploy/rspamd/local.d/university-dlp.token
   uid=$(docker exec mailplatform-rspamd id -u _rspamd)
   sudo chown "$uid" deploy/rspamd/local.d/university-dlp.token && chmod 600 deploy/rspamd/local.d/university-dlp.token
   ```
3. Set the address of the check in `dlp.lua` (`DLP.url`, or the variable `DLP_MAIL_CHECK_URL` of the rspamd
   container): `https://<dlp-server>/api/v1/mail-gateway/check`. A DLP server with the certificate of its own authority
   (`data/tls/ca.pem`) must be trusted by rspamd (`ssl_ca_path` in `options.inc`, or the system store of the container).
4. Load the module: rspamd runs `$LOCAL_CONFDIR/rspamd.local.lua` by itself. Mount `dlp.lua` there (rspamd service,
   `volumes:` of `docker-compose.yml`; keep a backup of the file first):
   ```yaml
       - ./deploy/rspamd/local.d/dlp.lua:/etc/rspamd/rspamd.local.lua:ro
   ```
   Check before restarting: `docker exec mailplatform-rspamd rspamadm configtest` → `syntax OK`;
   detectors: `docker exec -e DLP_LUA=/etc/rspamd/rspamd.local.lua mailplatform-rspamd rspamadm lua /tmp/dlp_selftest.lua`
   → `RESULT: 19/19`. Then `docker compose up -d rspamd` (a changed file only: `docker compose restart rspamd`).
5. Verify on the normal worker (`rspamc` of the controller needs a password and answers 401):
   ```sh
   printf 'From: t@kaztbu.edu.kz\r\nTo: x@gmail.com\r\nSubject: s\r\n\r\nИИН 900515300018\r\n' \
     | docker exec -i mailplatform-rspamd rspamc -h 127.0.0.1:11333 --user=t@kaztbu.edu.kz symbols
   ```
   The letter appears in **Почта → Проверенные письма**; with a Block rule for ИИН (Почта → Правила почты → Добавить
   черновиками, then publish it in Политики) and blocking on, `Action: reject`.
6. When the pilot looks right: **Почтовые сервисы → Проверка писем → Блокировать**. Back to observation: **Только наблюдать** (asks for
   the password).

## Sending letters let go (relay)

The DLP server sends a letter let go through a mail server, in the name of its sender, to its recipients. Name that
server in the console — **Почтовые сервисы → Проверка писем → Отправка выпущенных писем**: the server, the port, the
encryption and the account; «Сохранить и проверить соединение» connects and logs in without sending a letter, and the
letters that waited leave at once. The deployment may name it instead, and what it names wins:

```
DLP_MAIL_RELAY_HOST=mail.kaztbu.edu.kz
DLP_MAIL_RELAY_PORT=587            # 465 with DLP_MAIL_RELAY_TLS=tls, 25 with none
DLP_MAIL_RELAY_TLS=starttls        # starttls | tls | none
DLP_MAIL_RELAY_USERNAME=dlp-relay@kaztbu.edu.kz
DLP_MAIL_RELAY_PASSWORD_FILE=/etc/university-dlp/mail-relay.password   # or mail_relay_password in the vault
```

The account must be allowed to send in the name of the university's people (Stalwart: a relay account exempt from the
«sender must match the login» rule; Postfix: SASL with `smtpd_sender_login_maps` allowing it). Until the relay is set,
letters let go wait, and the console says so on **Почтовые сервисы → Проверка писем**.

## Turning it off

Remove the mount line from `docker-compose.yml` and `docker compose up -d rspamd`: rspamd works as before. In the console,
switch the mail server off (**Отключить**): the DLP server then answers nothing to its token, and the module decides by
`unreachable`.

## Verified (24.11.2026, test stand)

Real rspamd 3.8.1 (Ubuntu 24.04, WSL stand `dlp-ubuntu`, the rspamd service of the package stopped) with this module and
a Linux build of `dlp-server` — `rspamd_e2e.py` here, run as root inside the stand:
`python3 rspamd_e2e.py <linux dlp-server> dlp.lua dlp_selftest.lua`: configtest OK; built-in detectors 19/19; a clean letter goes; an ИИН inside a
CSV attachment is refused with the name of the rule (read on the DLP server); a letter of an Approval rule is held with
its number; an inbound letter (no authenticated user) is not checked; the events and the held letter are in the console;
with the DLP server stopped an ИИН is refused by the built-in detectors and a clean letter goes. Contract tests
`server/contract/test_mail_gateway.py` (refusal, audit mode, hold → open → release through a relay → the released letter
passes the check, refusal and expiry of held letters, tokens, forged agent claims), browser scenario
`frontend/tests/mail.spec.ts`.
