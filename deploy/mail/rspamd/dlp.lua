--[[
  University DLP — outbound content check for the Xatbox mail server (Stalwart → rspamd).

  Every message authenticated by one of our own users (i.e. sent FROM the university, submission
  path) passes through rspamd during the SMTP DATA stage. This module reads the subject and the
  text of the letter and looks for Kazakhstan personal data and other protected content with the
  SAME detectors the DLP agent and server use (the checksums match byte for byte), so the mail
  server refuses a letter that carries it outside — the same rules as the browser extension, but
  for every client (web mail, Outlook, Thunderbird, phone), not only the browser.

  It adds the symbol KZ_DLP_OUTBOUND with an option per finding. The score lives in dlp.conf:
  0 while the check is observed (audit), a reject-level score once it is trusted. Nothing of the
  letter text is logged — only which detectors fired.

  Attachments (document content, ЭЦП key files) are NOT read here yet: ClamAV already scans
  attachments for malware, and the browser extension checks files on the web path. Server-side
  attachment extraction is a later step.

  Self-test (safe, no mail touched), run inside the rspamd container:
      rspamadm lua /etc/rspamd/local.d/dlp.lua
  or on the host against a copy. It prints PASS/FAIL for the detector vectors and exits.
]]

local rspamd_regexp = require "rspamd_regexp"

local M = {}

-- false = audit (detect and log, deliver the letter). true = block (refuse at SMTP, the sender sees an error).
-- Owner decision 2026-11-16: block ALL outbound letters with protected data, inside the university too.
local ENFORCE = true
local REJECT_MESSAGE = "Pismo ne otpravleno: soderzhit zashchishchennye dannye (IIN, udostoverenie, schet, karta, klyuchi). Obratites v sluzhbu informacionnoy bezopasnosti. / Письмо отклонено: защищённые данные (University DLP)."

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

-- One 12-digit candidate: a valid ИИН or БИН, or a number with the shape of an ИИН (counted as an ИИН).
local function classify12(cand, counts, seen)
  if seen[cand] then return end
  seen[cand] = true
  if valid_iin(cand) then
    counts.kz_iin = (counts.kz_iin or 0) + 1
  elseif valid_bin(cand) then
    counts.kz_bin = (counts.kz_bin or 0) + 1
  elseif iin_shaped(cand) then
    counts.kz_iin = (counts.kz_iin or 0) + 1
  end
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
      for _, group in ipairs(groups) do
        if #group == 12 then classify12(group, counts, seen) end
      end
      local whole = table.concat(groups)
      if #groups > 1 and #whole == 12 then classify12(whole, counts, seen) end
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

-- What refuses a letter: the data itself, the same set the ready-made browser and agent policies block.
-- Company БИН (public, on every invoice) and the WORDS «персональные данные», «диагноз», «ведомость» are
-- only recorded (symbol KZ_DLP_MARKERS): blocking on them would refuse ordinary letters such as a consent
-- to the processing of personal data.
local BLOCKING = {
  kz_iin = true,
  kz_id_document = true,
  iban_kz = true,
  payment_card = true,
  credentials = true,
  confidential_marker = true,
}

if rspamd_config and not rawget(_G, "DLP_NO_REGISTER") then
  local SYMBOL = "KZ_DLP_OUTBOUND"
  local MARKERS = "KZ_DLP_MARKERS"
  local rspamd_logger = require "rspamd_logger"
  rspamd_logger.infox(rspamd_config, "university-dlp: dlp.lua loaded, registering %s", SYMBOL)
  local id = rspamd_config:register_symbol({
    name = SYMBOL,
    type = "callback",
    score = 0.0,
    group = "policy",
    description = "Outbound letter carries protected data (University DLP)",
    callback = function(task)
      -- Only outbound: a message authenticated by one of our users. Inbound mail is not our leak concern here.
      if not task:get_user() then return end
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
      -- Every hit (findings, authenticated user, recipients) is in rspamd's own per-message log line at
      -- notice level: grep the rspamd log for KZ_DLP_.
      if #recorded > 0 then
        table.sort(recorded)
        task:insert_result(MARKERS, 1.0, recorded)
      end
      if #blocked > 0 then
        table.sort(blocked)
        task:insert_result(SYMBOL, 1.0, blocked)
        -- Block: refuse the letter. Only reached for outbound (authenticated) mail that carries protected
        -- data; clean outbound mail, mail with markers only, and all inbound mail never get here.
        if ENFORCE then
          task:set_pre_result("reject", REJECT_MESSAGE, "university_dlp")
        end
      end
    end,
  })
  rspamd_config:register_symbol({
    name = MARKERS,
    type = "virtual",
    parent = id,
    score = 0.0,
    group = "policy",
    description = "Outbound letter mentions protected categories; recorded only (University DLP)",
  })
  rspamd_config:set_metric_symbol({ name = SYMBOL, score = 0.0, description = "Outbound letter carries protected data (University DLP)" })
  rspamd_config:set_metric_symbol({ name = MARKERS, score = 0.0, description = "Outbound letter mentions protected categories; recorded only (University DLP)" })
end

return M
