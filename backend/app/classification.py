"""Data minimization: return counts and classifier IDs, never raw matches."""

import re

CATALOG = [
    {
        "id": "kz_iin",
        "name": "ИИН/12-значный идентификатор РК",
        "description": "12 цифр с двухцикловой проверкой контрольного разряда; без проверки реестра и даты рождения",
    },
    {"id": "iban_kz", "name": "Банковский счёт KZ IBAN", "description": "20 символов и контроль MOD97"},
    {
        "id": "credentials",
        "name": "Учётные данные и приватные ключи",
        "description": "Маркеры приватного ключа и присваивания паролей/API-ключей",
    },
    {
        "id": "student_records",
        "name": "Учебные ведомости",
        "description": "Контекст студенческих списков и ведомостей, требует проверки аналитиком",
    },
    {
        "id": "confidential_marker",
        "name": "Конфиденциальные материалы",
        "description": "Явные маркеры классификации на русском, казахском и английском",
    },
]


def valid_iin(value):
    if not re.fullmatch(r"[0-9]{12}", value) or len(set(value)) == 1:
        return False
    digits = list(map(int, value))
    check = sum(d * w for d, w in zip(digits[:11], range(1, 12))) % 11
    if check == 10:
        check = sum(d * w for d, w in zip(digits[:11], [3, 4, 5, 6, 7, 8, 9, 10, 11, 1, 2])) % 11
    return check != 10 and check == digits[11]


def valid_iban(value):
    value = re.sub(r"\s", "", value).upper()
    if not re.fullmatch(r"KZ[0-9]{2}[A-Z0-9]{16}", value):
        return False
    number = "".join(str(ord(c) - 55) if c.isalpha() else c for c in value[4:] + value[:4])
    return int(number) % 97 == 1


def classify(text):
    text = text[:100000]
    lower = text.casefold()
    result = {}
    iins = set(re.findall(r"(?<![0-9])[0-9]{12}(?![0-9])", text))
    result["kz_iin"] = sum(valid_iin(x) for x in iins)
    result["iban_kz"] = sum(valid_iban(x) for x in set(re.findall(r"\bKZ[0-9]{2}[A-Z0-9]{16}\b", text, re.I)))
    result["credentials"] = len(
        re.findall(
            r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|\b(?:password|пароль|api[_-]?key|secret)\s*[:=]\s*[\S]{6,}",
            text,
            re.I,
        )
    )
    result["student_records"] = sum(
        lower.count(x)
        for x in ("список студентов", "экзаменационная ведомость", "студенттер тізімі", "student roster", "транскрипт")
    )
    result["confidential_marker"] = sum(
        lower.count(x)
        for x in ("конфиденциально", "құпия", "confidential", "коммерческая тайна", "для служебного пользования")
    )
    return [{"id": k, "count": v} for k, v in result.items() if v]


def minimize_metadata(value, depth=0):
    if depth > 8:
        return "[depth_limit]"
    if isinstance(value, dict):
        return {
            str(k)[:100]: minimize_metadata(v, depth + 1)
            for k, v in value.items()
            if str(k).casefold()
            not in {"text", "content", "password", "secret", "token", "body", "raw", "authorization"}
        }
    if isinstance(value, list):
        return [minimize_metadata(v, depth + 1) for v in value[:100]]
    if isinstance(value, str):
        return value[:2000]
    return value
