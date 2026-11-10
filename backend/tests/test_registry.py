"""0.4.0: regression tests for the audited defects and the specification section 10 entities."""
from datetime import datetime, timezone, timedelta
from uuid import uuid4

from sqlalchemy import insert, select, func
from test_system import client, make_agent, make_policy
from test_enterprise import user, login, future
from app.database import (Session, Event, Incident, IncidentEvent, IncidentAction, PolicyAssignment, UserRole, RolePermission,
    Endpoint, EndpointGroupMember, DeviceInventory, AgentVersion, Notification, now)
from app.registry import AGENT_TARGET_DEFAULT

ADMIN = 'Test-Password-Only-123!'

def publish(c, **kwargs):
    p = make_policy(c, **kwargs)
    r = c.post('/api/v1/policies/' + p['id'] + '/status', json={'status': 'active'})
    assert r.status_code == 200, r.text
    return p

def send(c, headers, event_type, details):
    e = {'event_id': str(uuid4()), 'event_type': event_type, 'occurred_at': now(), 'details': details}
    r = c.post('/api/v1/agents/events:batch', headers=headers, json={'events': [e]})
    assert r.status_code == 200, r.text
    return e['event_id'], r.json()

def stored(c, endpoint_id, event_id):
    return next(x for x in c.get('/api/v1/events', params={'endpoint_id': endpoint_id, 'limit': 500}).json()['items'] if x['id'] == event_id)

def department():
    return 'Dept-' + uuid4().hex[:8]

# ---------- audited defects ----------

def test_exceptions_apply_to_locally_inspected_content(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    p = publish(client, channel='file', condition='keyword', value='секретно', inspect_content=True, exceptions=['public'], department=dept)
    local = [{'policy_id': p['id'], 'version': p['version']}]
    hit, _ = send(client, h, 'file.inspected', {'path': 'C:\\share\\other\\a.txt', 'inspection_status': 'inspected', 'local_rule_matches': local})
    excluded, _ = send(client, h, 'file.inspected', {'path': 'C:\\share\\public\\a.txt', 'inspection_status': 'inspected', 'local_rule_matches': local})
    wrong_channel, _ = send(client, h, 'usb.volume_connected', {'serial': 'X-' + uuid4().hex, 'inspection_status': 'inspected', 'local_rule_matches': local})
    not_inspected, _ = send(client, h, 'file.inspected', {'path': 'C:\\share\\other\\b.txt', 'inspection_status': 'not_inspected', 'local_rule_matches': local})
    assert stored(client, i['endpoint_id'], hit)['matches']
    assert not stored(client, i['endpoint_id'], excluded)['matches']
    assert not stored(client, i['endpoint_id'], wrong_channel)['matches']
    assert not stored(client, i['endpoint_id'], not_inspected)['matches']

def test_usb_without_serial_is_not_trusted(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    p = publish(client, channel='usb', condition='untrusted', department=dept)
    blank, _ = send(client, h, 'usb.volume_connected', {'serial': '', 'model': 'NoName'})
    missing, _ = send(client, h, 'usb.volume_connected', {'model': 'NoName'})
    removed, _ = send(client, h, 'usb.volume_removed', {'path': 'E:', 'trusted': False})
    for event_id in (blank, missing):
        row = stored(client, i['endpoint_id'], event_id)
        assert any(m['id'] == p['id'] for m in row['matches'])
        assert row['details']['trusted'] is False and row['details']['trust_basis'] == 'no_serial'
    # A removal carries no identity: the agent's own claim is still ignored.
    assert 'trusted' not in stored(client, i['endpoint_id'], removed)['details']

def test_incident_action_keeps_assignee_and_resolution(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    p = publish(client, channel='usb', condition='any', department=dept)
    send(client, h, 'usb.volume_connected', {'serial': 'S-' + uuid4().hex})
    incident = next(x for x in client.get('/api/v1/incidents').json() if x['policy_id'] == p['id'])
    url = '/api/v1/incidents/' + incident['id'] + '/actions'
    assert client.post(url, json={'status': 'assigned', 'comment': 'assign', 'assignee': 'Иванов'}).status_code == 200
    r = client.post(url, json={'status': 'confirmed', 'comment': 'confirmed', 'resolution': 'Носитель изъят'}).json()
    assert r['assignee'] == 'Иванов' and r['resolution'] == 'Носитель изъят'
    r = client.post(url, json={'status': 'closed', 'comment': 'closing'})
    assert r.status_code == 200 and r.json()['assignee'] == 'Иванов' and r.json()['resolution'] == 'Носитель изъят'
    assert client.post(url, json={'status': 'investigating', 'comment': 'reopen', 'assignee': ''}).json()['assignee'] == ''
    with Session() as db:
        actions = list(db.scalars(select(IncidentAction).where(IncidentAction.incident_id == incident['id']).order_by(IncidentAction.at)))
        assert [a.status for a in actions] == ['new', 'assigned', 'confirmed', 'closed', 'investigating']
        assert db.scalar(select(func.count()).select_from(IncidentEvent).where(IncidentEvent.incident_id == incident['id'])) == 1

def test_retention_purge_handles_large_volume_and_keeps_linked_events(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    p = publish(client, channel='usb', condition='any', department=dept)
    linked, _ = send(client, h, 'usb.volume_connected', {'serial': 'KEEP-' + uuid4().hex})
    old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    total = 35000  # above SQLite's 32 766 bound-parameter limit that broke the ID-list implementation
    rows = [{'id': str(uuid4()), 'endpoint_id': i['endpoint_id'], 'event_type': 'file.created', 'occurred_at': old, 'received_at': old,
             'username': '', 'severity': 'low', 'outcome': 'audit', 'details': {}, 'matches': []} for _ in range(total)]
    with Session() as db:
        for start in range(0, total, 5000):
            db.execute(insert(Event), rows[start:start + 5000])
        db.get(Event, linked).received_at = old
        db.commit()
    assert client.get('/api/v1/settings/retention').json()['eligible']['events'] >= total
    r = client.post('/api/v1/settings/retention/purge', json={'confirmation': 'DELETE_EXPIRED_DATA'})
    assert r.status_code == 200 and r.json()['events'] >= total, r.text
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(Event).where(Event.endpoint_id == i['endpoint_id'])) == 1
        assert db.get(Event, linked) is not None
    assert client.get('/api/v1/settings/retention').json()['eligible']['events'] == 0

def test_audit_mode_registers_without_warning_alert_warns(client):
    quiet, loud = department(), department()
    _, hq, _ = make_agent(client, quiet); _, hl, _ = make_agent(client, loud)
    pq = publish(client, channel='usb', condition='any', mode='audit', department=quiet)
    pl = publish(client, channel='usb', condition='any', mode='alert', department=loud)
    send(client, hq, 'usb.volume_connected', {'serial': 'Q'}); send(client, hl, 'usb.volume_connected', {'serial': 'L'})
    with Session() as db:
        def counts(policy_id):
            incidents = db.scalar(select(func.count()).select_from(Incident).where(Incident.policy_id == policy_id))
            warnings = db.scalar(select(func.count()).select_from(Notification).join(Incident, Notification.incident_id == Incident.id).where(Incident.policy_id == policy_id))
            return incidents, warnings
        assert counts(pq['id']) == (1, 0)
        assert counts(pl['id']) == (1, 1)

# ---------- section 10 entities ----------

def test_role_catalog_and_multiple_roles(client):
    catalog = {r['id']: {p['id'] for p in r['permissions']} for r in client.get('/api/v1/roles').json()}
    assert catalog['auditor'] == {'read', 'audit', 'reports'} and catalog['endpoint_user'] == set()
    name = 'multi-' + uuid4().hex[:8]; password = 'Multi-Role-Password-123!'
    r = client.post('/api/v1/users', json={'username': name, 'name': 'Two roles', 'password': password, 'role': 'analyst', 'extra_roles': ['auditor']})
    assert r.status_code == 201 and r.json()['roles'] == ['analyst', 'auditor'], r.text
    assert {'investigate', 'audit'} <= set(r.json()['permissions'])
    uid_, version = r.json()['id'], r.json()['access_version']
    client.post('/api/v1/auth/logout'); login(client, name, password)
    assert client.get('/api/v1/audit-log').status_code == 200          # from auditor
    assert client.get('/api/v1/reports/events.csv').status_code == 200  # from analyst
    assert client.post('/api/v1/policies', json={'name': 'forbidden'}).status_code == 403
    client.post('/api/v1/auth/logout'); login(client, 'admin', ADMIN)
    r = client.put('/api/v1/users/' + uid_ + '/access', json={'role': 'analyst', 'name': 'One role', 'expected_version': version, 'reason': 'Remove the audit duty'})
    assert r.status_code == 200 and r.json()['roles'] == ['analyst'], r.text
    with Session() as db:
        assert set(db.scalars(select(UserRole.role_id).where(UserRole.user_id == uid_))) == {'analyst'}
        assert db.scalar(select(func.count()).select_from(RolePermission)) > 20
    client.post('/api/v1/auth/logout'); login(client, name, password)
    assert client.get('/api/v1/audit-log').status_code == 403

def test_device_groups_scope_policies_and_filters(client):
    dept = department(); second = 'Group-' + uuid4().hex[:8]
    i, h, _ = make_agent(client, dept); other, ho, _ = make_agent(client, dept)
    assert client.post('/api/v1/endpoint-groups', json={'name': second, 'description': 'Second membership'}).status_code == 201
    assert client.post('/api/v1/endpoint-groups', json={'name': second}).status_code == 409
    r = client.put('/api/v1/endpoints/' + i['endpoint_id'] + '/groups', json={'groups': ['Общая', second]})
    assert r.status_code == 200 and r.json()['groups'] == sorted(['Общая', second]), r.text
    p = publish(client, channel='usb', condition='any', department=dept, group=second)
    assert p['id'] in [x['id'] for x in client.get('/api/v1/agents/policy', headers=h).json()['policies']]
    assert p['id'] not in [x['id'] for x in client.get('/api/v1/agents/policy', headers=ho).json()['policies']]
    listed = client.get('/api/v1/endpoints', params={'group': second}).json()
    assert [e['id'] for e in listed] == [i['endpoint_id']] and second in listed[0]['groups']
    assert any(d['name'] == dept and d['endpoints'] == 2 for d in client.get('/api/v1/departments').json())
    assert any(g['name'] == second and g['endpoints'] == 1 for g in client.get('/api/v1/endpoint-groups').json())
    assert client.put('/api/v1/endpoints/' + i['endpoint_id'] + '/groups', json={'groups': ['  ']}).status_code == 422
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(EndpointGroupMember).where(EndpointGroupMember.endpoint_id == i['endpoint_id'])) == 2

def test_policy_assignments_follow_publication(client):
    dept = department()
    p = publish(client, channel='usb', condition='any', department=dept, group='Общая')
    with Session() as db:
        rows = {(a.target_type, a.target, a.version) for a in db.scalars(select(PolicyAssignment).where(PolicyAssignment.policy_id == p['id']))}
    assert rows == {('department', dept, 1), ('group', 'Общая', 1)}
    listed = next(x for x in client.get('/api/v1/policies').json() if x['id'] == p['id'])
    assert {a['target_type'] for a in listed['assignments']} == {'department', 'group'}
    client.post('/api/v1/policies/' + p['id'] + '/status', json={'status': 'paused'})
    with Session() as db:
        assert not list(db.scalars(select(PolicyAssignment).where(PolicyAssignment.policy_id == p['id'])))

def test_policy_effective_date_delays_delivery(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    later = (datetime.now(timezone.utc) + timedelta(days=2)).isoformat()
    p = publish(client, channel='usb', condition='any', department=dept, effective_from=later)
    assert p['id'] not in [x['id'] for x in client.get('/api/v1/agents/policy', headers=h).json()['policies']]
    event_id, _ = send(client, h, 'usb.volume_connected', {'serial': 'EARLY'})
    assert not stored(client, i['endpoint_id'], event_id)['matches']
    edited = client.put('/api/v1/policies/' + p['id'] + '?expected_version=1', json=p | {'effective_from': (datetime.now(timezone.utc) - timedelta(minutes=1)).isoformat()})
    assert edited.status_code == 200, edited.text
    assert client.post('/api/v1/policies/' + p['id'] + '/status', json={'status': 'active'}).status_code == 200
    assert p['id'] in [x['id'] for x in client.get('/api/v1/agents/policy', headers=h).json()['policies']]
    assert client.post('/api/v1/policies', json={'name': 'Bad date', 'effective_from': 'tomorrow'}).status_code == 422
    assert client.post('/api/v1/policies', json={'name': 'Naive date', 'effective_from': '2030-01-01T00:00:00'}).status_code == 422

def test_registration_can_be_revoked_and_history_is_kept(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    url = '/api/v1/endpoints/' + i['endpoint_id']
    assert client.post(url + '/unregister', json={'reason': 'x'}).status_code == 422
    assert client.post(url + '/unregister', json={'reason': 'Компьютер списан'}).status_code == 200
    assert client.post(url + '/unregister', json={'reason': 'Повторный отзыв'}).status_code == 409
    assert client.post('/api/v1/agents/heartbeat', headers=h, json={}).status_code == 401
    assert client.get(url).json()['status'] == 'unregistered'
    assert [e['id'] for e in client.get('/api/v1/endpoints', params={'status': 'unregistered', 'department': dept}).json()] == [i['endpoint_id']]
    history = client.get(url + '/history').json()
    assert [c['change'] for c in history['status_changes']] == ['Регистрация отозвана', 'Зарегистрирован']
    assert history['status_changes'][0]['details']['reason'] == 'Компьютер списан'

def test_endpoint_history_lists_recent_events(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    publish(client, channel='usb', condition='any', department=dept)
    sent = [send(client, h, 'usb.volume_connected', {'serial': 'H' + str(n)})[0] for n in range(3)]
    history = client.get('/api/v1/endpoints/' + i['endpoint_id'] + '/history').json()
    assert history['events_total'] == 3 and {e['id'] for e in history['events']} == set(sent)

def test_removable_device_inventory(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    serial = 'INV-' + uuid4().hex
    for _ in range(2):
        send(client, h, 'usb.volume_connected', {'serial': serial, 'model': 'Kingston DT', 'pnp_device_id': 'USBSTOR\\DISK&VEN_K', 'device_type': 'removable_storage'})
    send(client, h, 'usb.volume_connected', {'model': 'No identity'})
    rows = client.get('/api/v1/device-inventory', params={'endpoint_id': i['endpoint_id']}).json()
    assert len(rows) == 1 and rows[0]['serial'] == serial and rows[0]['connections'] == 2 and rows[0]['trusted'] is False and rows[0]['model'] == 'Kingston DT'
    client.post('/api/v1/trusted-devices', json={'serial': serial, 'name': 'Approved', 'reason': 'Inventory test', 'expires_at': future(), 'department': dept})
    send(client, h, 'usb.volume_connected', {'serial': serial})
    assert client.get('/api/v1/device-inventory', params={'q': serial}).json()[0]['trusted'] is True
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(DeviceInventory).where(DeviceInventory.endpoint_id == i['endpoint_id'])) == 1

def test_trusted_device_can_be_limited_to_a_device_group(client):
    dept = department(); group = 'Lab-' + uuid4().hex[:8]; serial = 'GRP-' + uuid4().hex
    inside, hi, _ = make_agent(client, dept); outside, ho, _ = make_agent(client, dept)
    client.put('/api/v1/endpoints/' + inside['endpoint_id'] + '/groups', json={'groups': [group]})
    p = publish(client, channel='usb', condition='untrusted', department=dept)
    r = client.post('/api/v1/trusted-devices', json={'serial': serial, 'name': 'Lab stick', 'reason': 'Group scoped', 'expires_at': future(), 'group': group})
    assert r.status_code == 201 and r.json()['group'] == group, r.text
    a, _ = send(client, hi, 'usb.volume_connected', {'serial': serial}); b, _ = send(client, ho, 'usb.volume_connected', {'serial': serial})
    assert not stored(client, inside['endpoint_id'], a)['matches']
    assert any(m['id'] == p['id'] for m in stored(client, outside['endpoint_id'], b)['matches'])

def test_agent_version_registry_and_target(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    client.post('/api/v1/agents/heartbeat', headers=h, json={'agent_version': '0.1.9'})
    data = client.get('/api/v1/agent-versions').json()
    assert data['target'] == AGENT_TARGET_DEFAULT
    old = next(v for v in data['versions'] if v['version'] == '0.1.9')
    assert old['status'] == 'outdated' and old['endpoints'] >= 1
    before = client.get('/api/v1/reports/summary').json()['outdated']
    assert client.put('/api/v1/agent-versions/target', json={'version': 'latest'}).status_code == 422
    assert client.put('/api/v1/agent-versions/target', json={'version': '0.1.9'}).status_code == 200
    try:
        assert client.get('/api/v1/reports/summary').json()['outdated'] < before
        assert client.get('/api/v1/operations/status').json()['agent_target_version'] == '0.1.9'
    finally:
        client.put('/api/v1/agent-versions/target', json={'version': AGENT_TARGET_DEFAULT})
    with Session() as db:
        assert db.scalar(select(func.count()).select_from(AgentVersion).where(AgentVersion.status == 'target')) == 1

def test_duplicate_hostname_raises_operational_alert(client):
    dept = department(); host = 'DUP-' + uuid4().hex[:8]; ids = []
    for _ in range(2):
        token = client.post('/api/v1/enrollment-tokens', json={'department': dept}).json()['token']
        ids.append(client.post('/api/v1/agents/enroll', json={'token': token, 'hostname': host}).json()['endpoint_id'])
    client.post('/api/v1/operations/check')
    alerts = [a for a in client.get('/api/v1/operations/alerts', params={'kind': 'duplicate_hostname', 'status': 'active', 'limit': 500}).json()['items'] if sorted(a['details']['endpoint_ids']) == sorted(ids)]
    assert len(alerts) == 1 and alerts[0]['severity'] == 'medium'
    client.post('/api/v1/endpoints/' + ids[0] + '/unregister', json={'reason': 'Устаревшая запись после переустановки'})
    client.post('/api/v1/operations/check')
    assert not [a for a in client.get('/api/v1/operations/alerts', params={'kind': 'duplicate_hostname', 'status': 'active', 'limit': 500}).json()['items'] if ids[0] in a['details']['endpoint_ids']]

def test_user_notice_is_returned_once_for_opted_in_policy(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    p = publish(client, channel='usb', condition='any', department=dept, notify_user=True)
    event = {'event_id': str(uuid4()), 'event_type': 'usb.volume_connected', 'occurred_at': now(), 'details': {'serial': 'N1'}}
    first = client.post('/api/v1/agents/events:batch', headers=h, json={'events': [event]}).json()
    assert [n['event_id'] for n in first['notices']] == [event['event_id']] and p['name'] in first['notices'][0]['text']
    assert client.post('/api/v1/agents/events:batch', headers=h, json={'events': [event]}).json()['notices'] == []

# ---------- reports ----------

def test_summary_is_aggregated_and_scoped(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    p = publish(client, channel='usb', condition='any', department=dept)
    for n in range(3):
        send(client, h, 'usb.volume_connected', {'serial': 'SUM' + str(n)})
    send(client, h, 'file.created', {'path': 'C:\\x.txt'})
    s = client.get('/api/v1/reports/summary', params={'days': 1}).json()
    assert next(x for x in s['policies'] if x['id'] == p['id'])['matches'] == 3
    assert s['policies'] == sorted(s['policies'], key=lambda row: -row['matches'])
    assert next(d for d in s['departments'] if d['name'] == dept) == {'name': dept, 'events': 4, 'incidents': 1}
    assert s['events'] == sum(t['events'] for t in s['trend']) and s['channels']['usb'] >= 3 and s['channels']['file'] >= 1
    assert any(a['action'] == 'policy.active' for a in s['admin_actions']) and s['agent_target_version'] == AGENT_TARGET_DEFAULT
    name = 'boss-' + uuid4().hex[:8]; password = 'Manager-Password-123!'
    client.post('/api/v1/users', json={'username': name, 'name': 'Boss', 'password': password, 'role': 'manager', 'department': dept})
    client.post('/api/v1/auth/logout'); login(client, name, password)
    scoped = client.get('/api/v1/reports/summary', params={'days': 1}).json()
    assert scoped['endpoints'] == 1 and scoped['events'] == 4 and scoped['incidents'] == 1 and scoped['policies'] == [] and scoped['admin_actions'] == []
    report = client.get('/api/v1/reports/operational').json()
    assert report['scope'] == dept and report['admin_actions'] == [] and report['investigations']['total'] == 1
    assert report['policy_application'] == [] and report['policy_errors'] == []  # rule names stay with the security team
    assert client.get('/api/v1/reports/incidents.csv').status_code == 403

def test_service_actor_names_cannot_be_logins(client):
    for name in ('monitor', 'System', 'backup-service'):
        r = client.post('/api/v1/users', json={'username': name, 'name': 'Impostor', 'password': 'Impostor-Password-123!', 'role': 'auditor'})
        assert r.status_code == 422, r.text

def test_operational_report_and_csv_exports(client):
    dept = department(); i, h, _ = make_agent(client, dept)
    p = publish(client, channel='usb', condition='any', department=dept)
    client.post('/api/v1/agents/heartbeat', headers=h, json={'agent_version': '0.0.1', 'policy_state': {p['id']: {'version': 1, 'status': 'failed'}}})
    send(client, h, 'usb.volume_connected', {'serial': 'REP'})
    incident = next(x for x in client.get('/api/v1/incidents').json() if x['policy_id'] == p['id'])
    client.post('/api/v1/incidents/' + incident['id'] + '/actions', json={'status': 'closed', 'comment': 'done', 'resolution': '=HYPERLINK("x")', 'assignee': 'Петров'})
    report = client.get('/api/v1/reports/operational', params={'days': 7}).json()
    host = client.get('/api/v1/endpoints/' + i['endpoint_id']).json()['hostname']
    assert any(o['hostname'] == host and o['agent_version'] == '0.0.1' for o in report['outdated'])
    assert any(e['hostname'] == host and e['reported_status'] == 'failed' for e in report['policy_errors'])
    row = next(a for a in report['policy_application'] if a['policy'] == p['name'])
    assert row['targeted'] == 1 and row['confirmed'] == 0
    result = next(r for r in report['investigations']['results'] if r['number'] == incident['number'])
    assert result['assignee'] == 'Петров' and result['hours_to_close'] >= 0 and report['investigations']['by_status']['closed'] >= 1
    assert any(a['actor'] == 'admin' for a in report['admin_actions'])
    with Session() as db:
        db.get(Endpoint, i['endpoint_id']).last_seen = (datetime.now(timezone.utc) - timedelta(hours=3)).isoformat(); db.commit()
    assert any(o['hostname'] == host for o in client.get('/api/v1/reports/operational').json()['offline'])
    csv_incidents = client.get('/api/v1/reports/incidents.csv', params={'status': 'closed'})
    assert csv_incidents.status_code == 200 and incident['number'] in csv_incidents.text and "'=HYPERLINK" in csv_incidents.text
    csv_endpoints = client.get('/api/v1/reports/endpoints.csv')
    assert csv_endpoints.status_code == 200 and host in csv_endpoints.text
    exported = [a for a in client.get('/api/v1/audit-log', params={'q': 'report.exported'}).json() if a['target'] in ('incidents.csv', 'endpoints.csv')]
    assert {a['target'] for a in exported} == {'incidents.csv', 'endpoints.csv'}
