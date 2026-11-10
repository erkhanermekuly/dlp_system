from datetime import datetime, timezone
from typing import Literal
from pydantic import BaseModel, Field, model_validator
import regex
from .classification import classify, CATALOG


class PolicyInput(BaseModel):
    name: str = Field(min_length=3, max_length=200)
    description: str = Field(default="", max_length=2000)
    channel: Literal["usb", "file", "web", "email", "print"] = "usb"
    category: str = Field(default="confidential", max_length=100)
    condition: Literal["any", "untrusted", "keyword", "regex", "extension", "classifier"] = "untrusted"
    value: str = Field(default="", max_length=500)
    department: str = Field(default="", max_length=200)
    group: str = Field(default="", max_length=200)
    endpoint_ids: list[str] = Field(default_factory=list, max_length=500)
    exceptions: list[str] = Field(default_factory=list, max_length=100)
    severity: Literal["low", "medium", "high", "critical"] = "high"
    mode: Literal["audit", "alert", "block", "approval"] = "alert"
    create_incident: bool = True
    inspect_content: bool = False
    minimum_matches: int = Field(default=1, ge=1, le=1000)
    # deny_write: removable disks become read-only; deny_all: removable disks are neither readable nor writable.
    usb_action: Literal["observe", "deny_write", "deny_all"] = "observe"
    # File channel only: restrict the rule to files written to removable media (optionally untrusted media only).
    location: Literal["any", "removable", "untrusted_removable"] = "any"
    # «Дата начала действия»: ISO 8601 with a time zone, or empty for immediate effect after publication.
    effective_from: str = Field(default="", max_length=40)
    # Ask the agent to show the workstation user a notice when this policy matches (agent-side opt-in).
    notify_user: bool = False

    @model_validator(mode="after")
    def validate_rule(self):
        if self.effective_from.strip():
            try:
                moment = datetime.fromisoformat(self.effective_from.strip().replace("Z", "+00:00"))
            except ValueError:
                raise ValueError("Дата начала действия должна быть в формате ISO 8601")
            if moment.tzinfo is None:
                raise ValueError("Укажите часовой пояс даты начала действия")
            self.effective_from = moment.astimezone(timezone.utc).isoformat()
        else:
            self.effective_from = ""
        if self.location != "any" and self.channel != "file":
            raise ValueError("Ограничение «съёмный носитель» применимо только к файловому каналу")
        if self.condition in ("keyword", "regex", "extension") and not self.value.strip():
            raise ValueError("Укажите значение условия")
        if self.condition == "regex":
            try:
                regex.compile(self.value)
            except regex.error:
                raise ValueError("Некорректное регулярное выражение")
        if self.condition == "classifier" and self.value not in {c["id"] for c in CATALOG}:
            raise ValueError("Неизвестный классификатор")
        if self.condition == "classifier" and not self.inspect_content:
            raise ValueError("Включите разрешённую проверку содержимого")
        return self


def assigned(config, endpoint):
    # A device may belong to several groups; `group` alone is used for objects without memberships.
    groups = getattr(endpoint, "group_names", None) or {endpoint.group}
    return (
        (not config.get("department") or config["department"] == endpoint.department)
        and (not config.get("group") or config["group"] in groups)
        and (not config.get("endpoint_ids") or endpoint.id in config["endpoint_ids"])
    )


def matches(config, event_type, details, local_match=False):
    if event_type.split(".")[0] != config["channel"]:
        return False
    location = config.get("location", "any")
    if location != "any":
        # «Запись на съёмный носитель»: the agent marks such files; trust of the medium is decided by the server.
        if details.get("removable") is not True:
            return False
        if location == "untrusted_removable" and details.get("trusted") is not False:
            return False
    haystack = " ".join(
        str(details.get(k, "")) for k in ("path", "filename", "text", "domain", "serial", "device_type")
    ).lower()
    if any(x.lower() in haystack for x in config.get("exceptions", []) if x):
        return False
    condition, value = config["condition"], config.get("value", "")
    if condition == "any":
        return True
    # The agent matched this keyword/regex rule against content that never leaves the workstation.
    # Channel and exceptions above still apply to that result.
    if local_match and condition in ("keyword", "regex"):
        return True
    if condition == "untrusted":
        return details.get("trusted") is False
    if condition == "classifier":
        classifications = classify(str(details["text"])) if "text" in details else details.get("classifications", [])
        return any(
            isinstance(c, dict)
            and c.get("id") == value
            and isinstance(c.get("count"), int)
            and c["count"] >= config.get("minimum_matches", 1)
            for c in classifications
        )
    if condition == "keyword":
        return any(v.strip().lower() in haystack for v in value.split(",") if v.strip())
    if condition == "extension":
        return any(
            str(details.get("path", details.get("filename", ""))).lower().endswith("." + v.strip().lower().lstrip("."))
            for v in value.split(",")
            if v.strip()
        )
    try:
        return bool(regex.search(value, haystack[:100000], flags=regex.IGNORECASE, timeout=0.03))
    except TimeoutError:
        raise


def evaluate(policy, event_type, details, local_match=False):
    try:
        matched = matches(policy, event_type, details, local_match)
    except TimeoutError:
        return {
            "matched": False,
            "evaluation_status": "timeout",
            "requested_action": "review",
            "enforcement_status": "failed",
            "note": "Лимит времени правила. Проверка не завершена.",
        }
    mode = policy["mode"]
    return {
        "matched": matched,
        "evaluation_status": "complete",
        "requested_action": mode if matched else "none",
        "enforcement_status": (
            "unsupported"
            if matched and mode in ("block", "approval")
            else ("audit" if mode == "audit" else "alert") if matched else "allowed"
        ),
        "note": "Обнаружение не является подтверждением утечки. Проверка правила не выполняет блокировку.",
    }
