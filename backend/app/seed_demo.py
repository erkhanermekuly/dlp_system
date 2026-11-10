"""Explicitly opt-in synthetic fixtures. Never run against a production database."""

import random
import secrets
from datetime import datetime, timezone, timedelta
from sqlalchemy import select
from .database import (
    Base,
    engine,
    Session,
    Endpoint,
    Policy,
    PolicyVersion,
    Event,
    Incident,
    IncidentEvent,
    IncidentAction,
    Audit,
    uid,
    now,
)
from .main import digest, audit
from .registry import AGENT_TARGET_DEFAULT, set_groups, ensure_department


def seed():
    Base.metadata.create_all(engine)
    rng = random.Random(42)
    with Session() as db:
        if db.scalar(select(Endpoint).where(Endpoint.hostname.like("DEMO-%"))):
            print("Demo data already exists")
            return
        departments = ["Бухгалтерия", "Приёмная комиссия", "Ректорат", "Научная лаборатория", "Кафедра информатики"]
        configs = [
            ("Контроль внешних накопителей", "usb", "any", "", "high"),
            ("Персональные данные студентов", "file", "keyword", "ИИН,студент", "critical"),
            ("Передача финансовых документов", "file", "extension", "xlsx,csv", "high"),
            ("Внешние веб-ресурсы", "web", "any", "", "medium"),
            ("Контроль почтовых вложений", "email", "any", "", "medium"),
        ]
        ps = []
        for name, channel, condition, value, severity in configs:
            config = {
                "name": name,
                "description": "Демонстрационное правило. Только синтетические события.",
                "channel": channel,
                "category": "confidential",
                "condition": condition,
                "value": value,
                "department": "",
                "group": "",
                "endpoint_ids": [],
                "exceptions": [],
                "severity": severity,
                "mode": "alert",
                "create_incident": True,
            }
            p = Policy(name=name, status="active", version=1, config=config)
            db.add(p)
            db.flush()
            ps.append(p)
            db.add(PolicyVersion(policy_id=p.id, version=1, config=config, author="demo-fixture"))
        eps = []
        for j in range(24):
            e = Endpoint(
                hostname=f"DEMO-PC-{j+1:03}",
                username=f"demo.user{j+1}",
                ip=f"192.0.2.{j+10}",
                os="Windows 11 Enterprise (DEMO)",
                agent_version=AGENT_TARGET_DEFAULT if j != 18 else "0.0.9",
                department=departments[j % 5],
                group="Демонстрационные",
                token_hash=digest(secrets.token_urlsafe(32)),
                last_seen=(datetime.now(timezone.utc) - timedelta(seconds=30 if j < 21 else 7200)).isoformat(),
                capabilities=["usb.audit", "file.audit"],
            )
            db.add(e)
            db.flush()
            eps.append(e)
            set_groups(db, e, ["Демонстрационные"] + (["Пилотная группа"] if j % 4 == 0 else []))
            ensure_department(db, e.department)
        for day in range(7):
            for j in range(rng.randint(30, 85)):
                e = rng.choice(eps)
                p = rng.choice(ps)
                at = (datetime.now(timezone.utc) - timedelta(days=day, minutes=rng.randint(0, 120))).isoformat()
                channel = p.config["channel"]
                eid = uid()
                event = Event(
                    id=eid,
                    endpoint_id=e.id,
                    event_type=channel + ".demo_observation",
                    occurred_at=at,
                    username=e.username,
                    severity=p.config["severity"],
                    outcome="audit",
                    details={
                        "synthetic": True,
                        "filename": "Демонстрационный документ.xlsx",
                        "inspection_status": "not_inspected",
                    },
                    matches=[{"id": p.id, "name": p.name, "version": 1, "mode": "alert"}],
                )
                db.add(event)
                if j < 2 and day < 4:
                    status = rng.choice(["new", "investigating", "assigned", "closed"])
                    incident = Incident(
                        number="DEMO-" + uid()[:8].upper(),
                        title=p.name,
                        endpoint_id=e.id,
                        policy_id=p.id,
                        severity=p.config["severity"],
                        status=status,
                        assignee="Демо-аналитик" if status != "new" else "",
                        created_at=at,
                        event_ids=[eid],
                        history=[
                            {
                                "at": at,
                                "actor": "demo-fixture",
                                "status": status,
                                "comment": "Синтетический сценарий для демонстрации интерфейса",
                            }
                        ],
                        resolution="Демонстрация" if status == "closed" else "",
                    )
                    db.add(incident)
                    db.flush()
                    db.add(IncidentEvent(incident_id=incident.id, event_id=eid))
                    db.add(
                        IncidentAction(
                            incident_id=incident.id,
                            at=at,
                            actor="demo-fixture",
                            status=status,
                            comment="Синтетический сценарий для демонстрации интерфейса",
                            resolution=incident.resolution,
                            assignee=incident.assignee,
                        )
                    )
        audit(db, "demo-fixture", "demo.seeded", details={"synthetic": True, "endpoints": 24})
        db.commit()
        print("Synthetic demo: 24 endpoints, 5 policies, events and incidents")


if __name__ == "__main__":
    seed()
