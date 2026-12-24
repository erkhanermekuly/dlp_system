--[[
  University DLP — the check of outbound letters on the mail server (Stalwart → rspamd).

  Every letter one of the university's users sends (authenticated, the submission path) passes through rspamd. This
  module sends the letter to the DLP server of the university (POST /api/v1/mail-gateway/check) and does what the DLP
  server answers: the letter goes, it is refused (the sender gets the reason), or it is held until the security
  officer lets it go or refuses it (the DLP server keeps it and sends it on itself when it is let go). What is
  protected is set in the DLP console: the policies of the channel «Электронная почта»; the subject, the text and
  every attachment (documents, archives, scans with OCR, key containers) are read on the DLP server, the letters and
  their attachments are events and incidents there, and held letters are in «Почта → Задержанные письма».

  When the DLP server does not answer, "tempfail" asks the sender to try again later. An installation can choose
  "local" to check only the subject and body, or "open" to pass the letter.

  It adds the symbol KZ_DLP_OUTBOUND to a refused or held letter (the send-time check of Xatbox looks for it), and
  KZ_DLP_MARKERS to a letter that goes with findings. Nothing of the letter is logged here — only which detectors
  fired and the answer.

  Self-test of the local detectors (safe, no mail touched), inside the rspamd container:
      DLP_LUA=/tmp/dlp.lua rspamadm lua /tmp/dlp_selftest.lua
]]

local rspamd_regexp = require "rspamd_regexp"

local M = {}

-- ---- the DLP server ----
local DLP = {
  -- The check of the DLP server.
  url = os.getenv("DLP_MAIL_CHECK_URL") or "https://dlp.kaztbu.edu.kz/api/v1/mail-gateway/check",
  -- The token of this mail server: «Почтовые сервисы → Проверка писем» in the DLP console shows it once. Keep it
  -- in a file only rspamd reads (chmod 600).
  token_file = os.getenv("DLP_MAIL_TOKEN_FILE") or "/etc/rspamd/local.d/university-dlp.token",
  -- Seconds to wait for the answer: archives and scans are read on the DLP server.
  timeout = 60,
  -- When the DLP server does not answer: "local", "open" or "tempfail" (see above).
  unreachable = "tempfail",
  -- false: the DLP server records what it would do and every letter goes (a pilot); true: its answers are done.
  enforce = true,
  version = "rspamd-dlp 2.0",
}

-- When the DLP server does not answer and the local detectors refuse a letter.
local REJECT_MESSAGE = "Pismo ne otpravleno: soderzhit zashchishchennye dannye (IIN, udostoverenie, schet, karta, klyuchi). Obratites v sluzhbu informacionnoy bezopasnosti. / Письмо отклонено: защищённые данные (University DLP)."
local TEMPFAIL_MESSAGE = "University DLP: proverka pisma vremenno nedostupna, povtorite pozzhe. / Проверка письма временно недоступна, повторите позже."

-- ---- numbers with a checksum: ИИН, БИН, платёжная карта (byte scan, ASCII-safe) ----

local function kz_digits(s)
  if #s ~= 12 then return nil end
  local d = {}
  local same = true
  for i = 1, 12 do
    local c = s:byte(i)
    if c < 48 or c > 57 then return nil end
    d[i] = c - 48
    if d[i] ~= d[1] then same = false end
  end
  if same then return nil end
  return d
end

-- The twelfth digit of an ИИН/БИН: weights 1..11, and 3..11,1,2 when the first sum gives 10.
local function kz_control(d)
  local check = 0
  for i = 1, 11 do check = check + d[i] * i end
  check = check % 11
  if check == 10 then
    local w = { 3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2 }
    check = 0
    for i = 1, 11 do check = check + d[i] * w[i] end
    check = check % 11
  end
  return check ~= 10 and check == d[12]
end

local function valid_iin(s)
  local d = kz_digits(s); if not d then return false end
  local month, day = d[3] * 10 + d[4], d[5] * 10 + d[6]
  if month < 1 or month > 12 or day < 1 or day > 31 or d[7] > 6 then return false end
  return kz_control(d)
end

local function valid_bin(s)
  local d = kz_digits(s); if not d then return false end
  local month = d[3] * 10 + d[4]
  if month < 1 or month > 12 or d[5] < 4 or d[5] > 6 or d[6] > 3 then return false end
  return kz_control(d)
end

-- The shape of an ИИН whatever its control digit: date of birth (YYMMDD) and the digit of century and sex.
-- The control digit is computed from the other eleven, so a number with a changed last digit still gives
-- the person away — the recipient restores the real ИИН in a second. A БИН never has this shape: its
-- fifth and sixth digits (40–63) are not a day of the month.
local function iin_shaped(s)
  local d = kz_digits(s); if not d then return false end
  local month, day = d[3] * 10 + d[4], d[5] * 10 + d[6]
  return month >= 1 and month <= 12 and day >= 1 and day <= 31 and d[7] <= 6
end

local function valid_card(num)
  local n = #num
  if n < 13 or n > 19 then return false end
  for i = 1, n do local c = num:byte(i); if c < 48 or c > 57 then return false end end
  local p2 = tonumber(num:sub(1, 2))
  local p4 = tonumber(num:sub(1, 4))
  local first = num:byte(1) - 48
  local known = false
  if first == 4 then
    known = (n == 13 or n == 16 or n == 19)
  elseif (p2 >= 51 and p2 <= 55) or (p4 >= 2221 and p4 <= 2720) then
    known = (n == 16)
  elseif p2 == 34 or p2 == 37 then
    known = (n == 15)
  elseif (p4 >= 2200 and p4 <= 2204) or p2 == 62 or p2 == 35 then
    known = (n >= 16)
  end
  if not known then return false end
  local sum, double = 0, false
  for i = n, 1, -1 do
    local dd = num:byte(i) - 48
    if double then dd = dd * 2; if dd > 9 then dd = dd - 9 end end
    sum = sum + dd
    double = not double
  end
  return sum % 10 == 0
end

local function is_digit(c) return c and c >= 48 and c <= 57 end

-- Whether the digits text[first..last] are a piece of a code in which letters and digits alternate (a UUID, a hash)
-- and not a number of their own: within 64 bytes on either side, without a break, letters and digits meet three times
-- or more; and whether they are glued to a letter. A label beside a number («ИИН060613555221», «ИС21-060613555221-v2») gives one or two. The server and the
-- agent decide the same way (insideCode in server/internal/core/rules.go, inside_code in the agent).
local function inside_code(text, first, last)
  local function kind(c)
    if not c then return nil end
    if c >= 48 and c <= 57 then return "digit" end
    if (c >= 97 and c <= 122) or (c >= 65 and c <= 90) then return "letter" end
    if c == 45 then return "dash" end
    return nil
  end
  -- The two bytes of a Latin letter with a mark (U+00C0–U+027F) or of a Cyrillic one (U+0400–U+04FF).
  local function letter_of_two(a, b)
    return a and b and ((a >= 0xC3 and a <= 0xC9) or (a >= 0xD0 and a <= 0xD3)) and b >= 0x80 and b <= 0xBF
  end
  local function sign_before(at)
    if at > 2 and letter_of_two(text:byte(at - 2), text:byte(at - 1)) then return "letter", 2 end
    if at > 1 then return kind(text:byte(at - 1)), 1 end
  end
  local function sign_after(at)
    if letter_of_two(text:byte(at), text:byte(at + 1)) then return "letter", 2 end
    return kind(text:byte(at)), 1
  end
  local function meet(a, b) return ((a == "digit" and b == "letter") or (a == "letter" and b == "digit")) and 1 or 0 end
  local changes, at, before = 0, first, "digit"
  while at > 1 and first - at < 64 and changes < 3 do
    local sign, width = sign_before(at)
    if not sign then break end
    changes, before, at = changes + meet(before, sign), sign, at - width
  end
  at, before = last + 1, "digit"
  while at <= #text and at - last - 1 < 64 and changes < 3 do
    local sign, width = sign_after(at)
    if not sign then break end
    changes, before, at = changes + meet(before, sign), sign, at + width
  end
  return changes >= 3, sign_before(first) == "letter" or sign_after(last + 1) == "letter"
end

-- One 12-digit candidate at text[first..last]: a valid ИИН or БИН, or a number with the shape of an ИИН (counted as an
-- ИИН). Inside a code only digits written together, with no letter glued to them and a right control digit, are one.
local function classify12(cand, counts, seen, text, first, last, together)
  if seen[cand] then return end
  if iin_shaped(cand) then
    local inside, glued = inside_code(text, first, last)
    if inside and (glued or not together or not valid_iin(cand)) then return end
    counts.kz_iin = (counts.kz_iin or 0) + 1
  elseif valid_bin(cand) then
    counts.kz_bin = (counts.kz_bin or 0) + 1
  end
  seen[cand] = true
end

-- Twelve digits standing apart from other digits → ИИН or БИН, each distinct value once: written together
-- (060613555221), or as a whole number split into groups by single spaces or dashes (060613 555221,
-- 0606-1355-5221). Only the whole grouped number counts, never a part of a longer one: the first twelve
-- digits of a card number 4111 1111 1111 1111 are not an ИИН.
local function scan_iin_bin(text, counts)
  local seen = {}
  local i, n = 1, #text
  while i <= n do
    if is_digit(text:byte(i)) and not is_digit(text:byte(i - 1)) then
      local groups, current = {}, {}
      local j = i
      while j <= n do
        local c = text:byte(j)
        if is_digit(c) then
          current[#current + 1] = string.char(c); j = j + 1
        elseif (c == 32 or c == 45) and #current > 0 and is_digit(text:byte(j + 1)) then
          groups[#groups + 1] = table.concat(current); current = {}; j = j + 1
        else
          break
        end
      end
      if #current > 0 then groups[#groups + 1] = table.concat(current) end
      local first = i
      for _, group in ipairs(groups) do
        if #group == 12 then classify12(group, counts, seen, text, first, first + 11, true) end
        first = first + #group + 1
      end
      local whole = table.concat(groups)
      if #groups > 1 and #whole == 12 then classify12(whole, counts, seen, text, i, j - 1, false) end
      i = (j > i) and j or (i + 1)
    else
      i = i + 1
    end
  end
end

-- 13–19 digits, alone or in groups split by a single space or dash, standing apart from other digits.
local function scan_cards(text, counts)
  local seen = {}
  local i, n = 1, #text
  while i <= n do
    if is_digit(text:byte(i)) and not is_digit(text:byte(i - 1)) then
      local digits = {}
      local j = i
      while j <= n do
        local c = text:byte(j)
        if is_digit(c) then
          digits[#digits + 1] = string.char(c); j = j + 1
        elseif (c == 32 or c == 45) and is_digit(text:byte(j + 1)) then
          j = j + 1
        else
          break
        end
      end
      if not is_digit(text:byte(j)) then
        local num = table.concat(digits)
        if #num >= 13 and #num <= 19 and not seen[num] and valid_card(num) then
          seen[num] = true
          counts.payment_card = (counts.payment_card or 0) + 1
        end
      end
      i = (j > i) and j or (i + 1)
    else
      i = i + 1
    end
  end
end

-- KZ IBAN: KZ + 2 digits + 16 alphanumerics, MOD 97. Found on a copy with spaces removed too.
local function valid_iban(s)
  if not s:match("^KZ%d%d[A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9][A-Z0-9]$") then
    return false
  end
  local rearr = s:sub(5) .. s:sub(1, 4)
  local rem = 0
  for i = 1, #rearr do
    local c = rearr:byte(i)
    if c >= 65 and c <= 90 then
      rem = (rem * 100 + (c - 65) + 10) % 97
    else
      rem = (rem * 10 + (c - 48)) % 97
    end
  end
  return rem == 1
end

local function scan_iban(text, counts)
  local up = text:upper()
  local variants = { up, (up:gsub("%s", "")) }
  local seen = {}
  for _, hay in ipairs(variants) do
    local pos = 1
    while true do
      local s = hay:find("KZ", pos, true)
      if not s then break end
      local cand = hay:sub(s, s + 19)
      if #cand == 20 and not seen[cand] and valid_iban(cand) then
        seen[cand] = true
        counts.iban_kz = (counts.iban_kz or 0) + 1
      end
      pos = s + 1
    end
  end
end

-- ---- text markers: compiled PCRE (UTF-8), presence is enough (policy triggers on one match) ----

local function re(pattern, flags)
  local r = rspamd_regexp.create(pattern, flags or "iu")
  if not r then error("bad regex: " .. pattern) end
  return r
end

local markers = {
  kz_id_document = re([[(?:удостоверени[еяю]\s+личности|уд\.\s*личн\.?|жеке\s+куәлі[кг]\S*|төлқұжат\S*|паспорт\S*|identity\s+card|id\s+card|passport)[^0-9\n]{0,30}?(?:№\s*)?N?[0-9]{8,9}]]),
  credentials = re([[-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|(?:password|пароль|api[_-]?key|secret)\s*[:=]\s*\S{6,}]]),
  student_records = re([[список\S* студент|экзаменационн\S* ведомост|ведомост\S* успеваемост|зач[её]тн\S* книжк|журнал\S* успеваемост|транскрипт|студенттер тізім|емтихан ведомос|бағалау ведомос|сынақ кітапша|student roster|grade ?book|grade report|transcript of records]]),
  confidential_marker = re([[конфиденциальн|коммерческ\S* тайн|для служебного пользования|не для распространения|құпия|қызметтік пайдалану үшін|таратуға жатпайды|confidential|internal use only|not for distribution|do not distribute]]),
  personal_data_marker = re([[персональн\S* данн|дербес деректер|жеке деректер|personal data|personally identifiable|personal information]]),
  medical_data = re([[медицинск\S* карт|врачебн\S* тайн|диагноз|медициналық карта|дәрігерлік құпия|диагнозы|medical record|diagnosis|health record]]),
}

-- Returns a table classifier-id -> count for the text (subject + body already joined).
function M.detect(text)
  if type(text) ~= "string" or #text == 0 then return {} end
  if #text > 100000 then text = text:sub(1, 100000) end
  local counts = {}
  scan_iin_bin(text, counts)
  scan_cards(text, counts)
  scan_iban(text, counts)
  for id, r in pairs(markers) do
    if r:match(text) then counts[id] = 1 end
  end
  return counts
end

-- ---- self-test (no rspamd task needed) ----

function M.selftest()
  local cases = {
    { "ИИН 900515300018 в тексте", "kz_iin" },
    { "БИН 180640021138", "kz_bin" },
    { "Счёт KZ05125KZT1001300334", "iban_kz" },
    { "Счёт KZ 05 125KZT1001 300334 с пробелами", "iban_kz" },
    { "Карта 4111 1111 1111 1111", "payment_card" },
    { "удостоверение личности № 012345678", "kz_id_document" },
    { "password: hunter2secret", "credentials" },
    { "Экзаменационная ведомость группы", "student_records" },
    { "Документ: Конфиденциально", "confidential_marker" },
    { "Обрабатываем персональные данные", "personal_data_marker" },
    { "Встреча в 15:00, обычное письмо без данных", nil },
    { "Номер заказа 1234 5678 9012 3456", nil }, -- 16 digits, fails Luhn, and no part of it is an ИИН
    { "ИИН 900515300017 с неверной контрольной цифрой", "kz_iin" }, -- the shape of an ИИН is enough
    { "060613555222", "kz_iin" }, -- the number sent from 001@ on 2026-11-16 (control digit changed)
    { "ИИН 060613 555221 через пробел", "kz_iin" },
    { "ИИН 0606-1355-5221 через дефисы", "kz_iin" },
    { "ИИН 060613555221 2 экз.", "kz_iin" }, -- a number right after it does not hide it
    { "smoke-ab7ec421-aae5-4010-9441-4146573e0934", nil }, -- digits inside a UUID
    { "зшоке-7ес421с1-аае5-4010-9441-4146Ұ573е0934", nil }, -- the same as a reader of pictures gives it
    { "commit a3f9c2d1b060613555222e4, a3f9c2d1b060613555221e4", nil }, -- digits inside a hash
    { "snoke-6afld2e9-cétia-udlld-92bF-830604512680", nil }, -- a letter with a mark does not end the code
    { "ИИН060613555222г, ИС21-060613555223-v2", "kz_iin" }, -- a label beside the number is no code
    { "a3f9c2d1-060613555221.pdf", "kz_iin" }, -- written together, the control digit is right
    { "Номер заказа 123456789012", nil }, -- month 34: not a date of birth
    { "Индексы 010000 050000", nil }, -- month 00
  }
  local ok = 0
  for _, c in ipairs(cases) do
    local counts = M.detect(c[1])
    local want = c[2]
    local got_any = next(counts) ~= nil
    local pass
    if want then
      pass = (counts[want] or 0) >= 1
    else
      pass = not got_any
    end
    local found = {}
    for k, v in pairs(counts) do found[#found + 1] = k .. "=" .. v end
    print(string.format("  %s  want=%-20s got=%s", pass and "ok  " or "FAIL", tostring(want), table.concat(found, ",")))
    if pass then ok = ok + 1 end
  end
  print(string.format("RESULT: %d/%d", ok, #cases))
  return ok == #cases
end

-- ---- rspamd plugin registration ----
-- Skipped when the file is loaded only for its detectors (self-test sets DLP_NO_REGISTER), because under
-- `rspamadm lua` rspamd_config also exists.

-- What the local detectors refuse when the DLP server does not answer: the data itself, the set the ready-made
-- policies block. Company БИН (public, on every invoice) and the WORDS «персональные данные», «диагноз», «ведомость»
-- are only recorded: blocking on them would refuse ordinary letters such as a consent to the processing of data.
local BLOCKING = {
  kz_iin = true,
  kz_id_document = true,
  iban_kz = true,
  payment_card = true,
  credentials = true,
  confidential_marker = true,
}

-- The token of this mail server, read once when rspamd loads the module.
local function read_token()
  local file = io.open(DLP.token_file, "r")
  if not file then return nil end
  local token = file:read("*l")
  file:close()
  if token then token = token:gsub("%s+", "") end
  if token == "" then return nil end
  return token
end

-- What the local detectors find in the subject and the text: refused options and recorded ones.
local function local_findings(task)
  local parts = { task:get_subject() or "" }
  for _, p in ipairs(task:get_text_parts() or {}) do
    local c = p:get_content()
    if c then parts[#parts + 1] = tostring(c) end
  end
  local counts = M.detect(table.concat(parts, "\n"))
  local blocked, recorded = {}, {}
  for found, n in pairs(counts) do
    local option = found .. ":" .. n
    if BLOCKING[found] then blocked[#blocked + 1] = option else recorded[#recorded + 1] = option end
  end
  table.sort(blocked)
  table.sort(recorded)
  return blocked, recorded
end

if rspamd_config and not rawget(_G, "DLP_NO_REGISTER") then
  local SYMBOL = "KZ_DLP_OUTBOUND"
  local MARKERS = "KZ_DLP_MARKERS"
  local UNREACHABLE = "KZ_DLP_UNREACHABLE"
  local rspamd_logger = require "rspamd_logger"
  local rspamd_http = require "rspamd_http"
  local ucl = require "ucl"
  local token = read_token()
  if token then
    rspamd_logger.infox(rspamd_config, "university-dlp: asking %s about outbound letters", DLP.url)
  else
    rspamd_logger.errx(rspamd_config, "university-dlp: no token in %s, unavailable policy is %s", DLP.token_file, DLP.unreachable)
  end

  -- The DLP server did not answer, or answered nothing usable.
  local function without_server(task, why)
    rspamd_logger.warnx(task, "university-dlp: the DLP server did not answer (%s); deciding %s", why, DLP.unreachable)
    task:insert_result(UNREACHABLE, 1.0, { why })
    if DLP.unreachable == "tempfail" then
      if DLP.enforce then task:set_pre_result("soft reject", TEMPFAIL_MESSAGE, "university_dlp") end
      return
    end
    if DLP.unreachable ~= "local" then return end
    local blocked, recorded = local_findings(task)
    if #recorded > 0 then task:insert_result(MARKERS, 1.0, recorded) end
    if #blocked > 0 then
      task:insert_result(SYMBOL, 1.0, blocked)
      if DLP.enforce then task:set_pre_result("reject", REJECT_MESSAGE, "university_dlp") end
    end
  end

  local id = rspamd_config:register_symbol({
    name = SYMBOL,
    type = "callback",
    score = 0.0,
    group = "policy",
    description = "Outbound letter refused or held by University DLP",
    callback = function(task)
      -- Only outbound: a letter authenticated by one of the university's users.
      local user = task:get_user()
      if not user then return end
      if not token then return without_server(task, "no token") end
      rspamd_logger.debugm("university_dlp", task, "university-dlp: asking about a letter of %s", user)
      local headers = {
        ["Authorization"] = "Bearer " .. token,
        ["Content-Type"] = "message/rfc822",
        ["X-DLP-Gateway-Version"] = DLP.version,
        ["X-DLP-Mail-User"] = user,
        ["X-DLP-Mail-Enforce"] = DLP.enforce and "1" or "0",
      }
      local from = task:get_from("smtp")
      if from and from[1] and from[1].addr then headers["X-DLP-Mail-From"] = from[1].addr end
      local recipients = {}
      for _, rcpt in ipairs(task:get_recipients("smtp") or {}) do
        if rcpt.addr and rcpt.addr ~= "" then recipients[#recipients + 1] = rcpt.addr end
      end
      if #recipients > 0 then headers["X-DLP-Mail-Rcpt"] = table.concat(recipients, ",") end
      rspamd_http.request({
        task = task,
        url = DLP.url,
        method = "POST",
        body = task:get_content(),
        headers = headers,
        timeout = DLP.timeout,
        callback = function(err, code, body)
          if err then return without_server(task, tostring(err)) end
          if code ~= 200 then return without_server(task, "HTTP " .. tostring(code)) end
          local parser = ucl.parser()
          local ok = parser:parse_string(tostring(body))
          local answer = ok and parser:get_object() or nil
          if type(answer) ~= "table" or type(answer.action) ~= "string" then return without_server(task, "no answer") end
          local findings = {}
          for _, option in ipairs(answer.findings or {}) do findings[#findings + 1] = tostring(option) end
          if answer.action == "reject" or answer.action == "hold" then
            if #findings == 0 then findings = { answer.action } end
            task:insert_result(SYMBOL, 1.0, findings)
            -- A held letter is refused here too: the DLP server keeps it and sends it on itself if it is let go.
            task:set_pre_result("reject", answer.message or REJECT_MESSAGE, "university_dlp")
            rspamd_logger.infox(task, "university-dlp: %s %s", answer.action, answer.held or "")
          elseif #findings > 0 then
            task:insert_result(MARKERS, 1.0, findings)
          end
        end,
      })
    end,
  })
  rspamd_config:register_symbol({
    name = MARKERS,
    type = "virtual",
    parent = id,
    score = 0.0,
    group = "policy",
    description = "Outbound letter with findings that goes (University DLP)",
  })
  rspamd_config:register_symbol({
    name = UNREACHABLE,
    type = "virtual",
    parent = id,
    score = 0.0,
    group = "policy",
    description = "The DLP server did not answer about an outbound letter (University DLP)",
  })
  for _, name in ipairs({ SYMBOL, MARKERS, UNREACHABLE }) do
    rspamd_config:set_metric_symbol({ name = name, score = 0.0, description = "University DLP" })
  end
end

return M
