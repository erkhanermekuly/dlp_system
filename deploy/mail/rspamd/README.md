# University DLP on the mail server (Stalwart → rspamd)

> **State: turned off on 2026-11-16** at the owner's request, until the IB specialist has a control panel for
> mail DLP (mail events in the DLP console, policies from the console). Nothing of it runs on the server now:
> rspamd is back to its original configuration and the Xatbox API to its original binary. Everything needed to
> turn it on again — this plugin, the Xatbox send-time check (`dlp.go`, a patch) and the steps — is kept on the
> server in `~/university-dlp/` (`README.txt`). The quick-reply fix in the Xatbox web (shows the server's reason
> for a failed send) is not DLP and stays.

The university mail server (`mail.kaztbu.edu.kz`) is **Stalwart Mail Server** with **rspamd** on the
SMTP DATA stage (milter). Every message a university user sends passes through rspamd. This check
reads the subject and text of outbound letters and refuses the ones that carry Kazakhstan personal
data or other protected content — the same detectors as the DLP agent and browser extension, but
for **every** client (web mail, Outlook/Thunderbird, phone), not only the browser.

It covers the message **text**. Attachment content is not read here (ClamAV already scans
attachments; the browser extension checks files on the web path).

## Files

- `dlp.lua` — the rspamd plugin. Detectors (ИИН, БИН, KZ IBAN, payment card, удостоверение/паспорт,
  credentials, confidential/student/personal/medical markers) ported byte-for-byte from the Go
  server (`server/internal/core/rules.go`) and the agent. Registers the symbol `KZ_DLP_OUTBOUND`,
  scored 0 (audit). Fires only on authenticated (outbound) mail (`task:get_user()`).
- `dlp_selftest.lua` — runs the detector vectors without touching mail.

## How it is loaded

rspamd runs `$LOCAL_CONFDIR/rspamd.local.lua` automatically (`dofile`, from
`/usr/share/rspamd/rules/rspamd.lua`). So `dlp.lua` is bind-mounted onto that path. (The `lua = …`
directive inside `rspamd.conf.local` does **not** work in this image — the path is accepted into the
config but the script is never executed; only `rspamd.local.lua` is `dofile`d. That is why this uses
the `rspamd.local.lua` mount.)

## Where it goes on the server

Repo: `/home/admxat/email-server`, rspamd configs under `deploy/rspamd/`.

- `dlp.lua` → `deploy/rspamd/local.d/dlp.lua` on the host, bind-mounted to the auto-loaded path by one
  line added to the rspamd service's `volumes:` in `docker-compose.yml`:

  ```yaml
      - ./deploy/rspamd/local.d/dlp.lua:/etc/rspamd/rspamd.local.lua:ro
  ```

  (`deploy/rspamd/local.d` is already mounted at `/etc/rspamd/local.d`, where the file also appears but
  is inert — rspamd does not auto-parse `*.lua` in `local.d`.)

## Deploy (audit mode — blocks nothing)

1. Copy `dlp.lua` into `deploy/rspamd/local.d/`.
2. Add the mount line above to the rspamd service in `docker-compose.yml` (keep a backup first:
   `cp docker-compose.yml docker-compose.yml.bak-dlp`), then `docker compose config -q` to validate.
3. **Validate the config before recreating** (does not touch the running rspamd):
   ```sh
   docker cp deploy/rspamd/local.d/dlp.lua mailplatform-rspamd:/etc/rspamd/rspamd.local.lua
   docker exec mailplatform-rspamd rspamadm configtest   # must print: syntax OK
   ```
4. Recreate only rspamd (≈5 s; while it is down Stalwart defers submissions and clients retry — no mail
   is lost, the same fail-closed behaviour as when ClamAV is briefly unavailable):
   ```sh
   docker compose up -d rspamd
   ```
5. Verify the symbol fires on an authenticated (outbound) message. **Test against the normal worker on
   `127.0.0.1:11333`**, not the default, because `rspamc` otherwise talks to the controller, which needs
   a password and returns `401` (a 401 is an auth error, not "symbol missing"):
   ```sh
   printf 'From: t@kaztbu.edu.kz\r\nTo: x@gmail.com\r\nSubject: s\r\n\r\nИИН 900515300018\r\n' \
     | docker exec -i mailplatform-rspamd rspamc -h 127.0.0.1:11333 --user=t@kaztbu.edu.kz symbols
   # expect:  Symbol: KZ_DLP_OUTBOUND (0.00)[kz_iin:1]
   ```

## What refuses a letter, what is only recorded

- **`KZ_DLP_OUTBOUND` — refuses** (with `ENFORCE = true`): ИИН, удостоверение личности/паспорт (ru + kk),
  KZ IBAN, payment card (prefix + Luhn), passwords and private keys, the «КОНФИДЕНЦИАЛЬНО» /
  «для служебного пользования» classification. The same set the ready-made browser and agent policies block.
- **`KZ_DLP_MARKERS` — recorded only**: company БИН (public, on every invoice) and the words
  «персональные данные», «диагноз», «ведомость/транскрипт». Blocking on words would refuse ordinary letters
  such as a consent to the processing of personal data.

**ИИН by its shape.** Twelve digits with a valid date of birth (YYMMDD) and a century/sex digit 0–6 count as an
ИИН even when the control digit is wrong: the control digit is computed from the other eleven, so a changed
last digit hides nothing (found on 2026-11-16: a test sender was refused 22 times, then `060613555222` — the
real number with its last digit changed — went through). Also caught when split by single spaces or dashes
(`060613 555221`, `0606-1355-5221`); only a whole grouped number counts, never the first twelve digits of a
longer one (a card number is a card, not an ИИН). A БИН never has the ИИН shape (its day field is 40–63).

## Verified on the server (2026-11-16, blocking)

Refused: `060613555222`, `060613 555221`, `0606-1355-5221`, a valid ИИН, card `4111 1111 1111 1111` (as a card
only), «КОНФИДЕНЦИАЛЬНО». Let through: order number `123456789012` (month 34), postal codes, a clean letter.
Recorded only: БИН, «согласие на обработку персональных данных», «диагноз», «экзаменационная ведомость».
Detector vectors: 19/19 (`dlp_selftest.lua`).

Note: the browser extension, the Windows agent and the DLP server still count an ИИН only with a correct
control digit; the mail rule is stricter.

## Audit vs blocking

`dlp.lua` has a top-level flag:

```lua
local ENFORCE = true   -- false = audit (detect + log, deliver); true = block (refuse at SMTP)
```

When `ENFORCE = true`, the callback calls `task:set_pre_result("reject", REJECT_MESSAGE, "university_dlp")`
for an outbound letter that carries protected data, so the sender gets an SMTP 5xx and the letter is never
delivered. Clean outbound and all inbound mail are never rejected by this.

Change the flag, then **restart** rspamd so the mounted Lua reloads:

```sh
docker compose restart rspamd      # NOT `up -d` — that does not recreate on a file-content-only change
```

Verify (normal worker, authenticated = outbound):

```sh
printf 'From: t@kaztbu.edu.kz\r\nTo: x@gmail.com\r\nSubject: s\r\n\r\nИИН 900515300018\r\n' \
  | docker exec -i mailplatform-rspamd rspamc -h 127.0.0.1:11333 --user=t@kaztbu.edu.kz symbols | grep '^Action:'
# ENFORCE=true -> Action: reject ; ENFORCE=false -> Action: no action (KZ_DLP_OUTBOUND still listed)
```

Owner decision 2026-11-16: block **all** outbound letters with protected data (internal too). `ENFORCE = true`
is live on the server.

## Roll back

Remove the mount line from `docker-compose.yml` and `docker compose up -d rspamd` (or
`docker exec mailplatform-rspamd rm /etc/rspamd/rspamd.conf.local && docker compose up -d rspamd`).
Delete `deploy/rspamd/local.d/dlp.lua`. rspamd returns to its previous behaviour.

## Not covered yet

- Attachment content (documents, ЭЦП key files) server-side — needs text extraction (Tika/Tesseract);
  ClamAV scans attachments for malware only.
- Reporting the event to the central DLP server (`web.message`-style). The hit is in rspamd logs and
  message headers now; forwarding it to the DLP console is a later step.
