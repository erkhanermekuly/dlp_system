"""Builds the test realm of the Keycloak stand from university-dlp-realm.json (beside this file).

Usage: python stand-realm.py university-dlp-realm.json <keycloak>/data/import/kaztbu-realm.json, then
<keycloak>/bin/kc start-dev --http-port 8180 --import-realm. Not for production: it relaxes TLS and redirect URIs.

The stand differs from the template: redirect URIs of any local port, a known client secret and test people.
Only kc.otp must set up OTP at first sign-in:
  kc.aliya     in dlp-admins
  kc.marat     in dlp-admins
  kc.student   in no group
  admin        in dlp-admins (clashes with the local administrator of the console)
  kc.otp       in dlp-admins, with OTP enrollment required
"""

import json
import sys
from pathlib import Path

template, out = Path(sys.argv[1]), Path(sys.argv[2])
realm = json.loads(template.read_text(encoding="utf-8"))
realm["sslRequired"] = "none"
for action in realm["requiredActions"]:
    action["defaultAction"] = False
client = realm["clients"][0]
client["secret"] = "Stand-Client-Secret-1"
client["redirectUris"] = ["http://127.0.0.1*", "http://localhost*"]
client["attributes"]["post.logout.redirect.uris"] = "+"

PASSWORD = "Stand-User-Pass-1!"


def person(username, first, last, groups):
    return {
        "username": username,
        "enabled": True,
        "firstName": first,
        "lastName": last,
        "email": username + "@test.kaztbu.local",
        "emailVerified": True,
        "credentials": [{"type": "password", "value": PASSWORD, "temporary": False}],
        "groups": groups,
    }


realm["users"] = [
    person("kc.aliya", "Алия", "Сейткали", ["/dlp-admins"]),
    person("kc.marat", "Марат", "Жумабеков", ["/dlp-admins"]),
    person("kc.student", "Студент", "Первый", []),
    person("admin", "Тёзка", "Администратора", ["/dlp-admins"]),
    {**person("kc.otp", "Тест", "OTP", ["/dlp-admins"]), "requiredActions": ["CONFIGURE_TOTP"]},
]
out.parent.mkdir(parents=True, exist_ok=True)
out.write_text(json.dumps(realm, ensure_ascii=False, indent=2), encoding="utf-8")
print("realm written:", out)
