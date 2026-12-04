// Package enterprise serves the administrative side of the platform: account security, trusted media
// and their approval, incident evidence, integrations, retention, audit integrity, service status and
// agent releases. It also provides the host commands break-glass, maintenance and grants.
package enterprise

import (
	"io"
	"net/http"
	"time"

	"universitydlp/internal/core"
)

func init() {
	core.RegisterModule(core.Module{Name: "enterprise", Routes: register, Command: command, Background: keepEventMonths})
}

func register(app *core.App) {
	app.Route("GET /api/v1/classifiers", core.Permission("read"), classifiers)
	app.Route("POST /api/v1/policies/{policy_id}/review", core.Permission("publish"), reviewPolicy)
	app.Route("GET /api/v1/enforcement-tests", core.Permission("read"), enforcementTests)
	app.Route("POST /api/v1/enforcement-tests", core.Permission("settings"), certifyEnforcement)

	app.Route("GET /api/v1/auth/security", core.Session, security)
	app.Route("POST /api/v1/auth/password", core.Session, changePassword)
	app.Route("POST /api/v1/users/{user_id}/reset-password", core.Permission("users"), resetPassword)
	app.Route("POST /api/v1/auth/recovery-codes", core.Session, recoveryCodes)
	app.Route("GET /api/v1/auth/sessions", core.Session, sessions)
	app.Route("DELETE /api/v1/auth/sessions/{session_id}", core.Session, revokeSession)

	app.Route("GET /api/v1/trusted-devices", core.Permission("read"), trustedDevices)
	app.Route("POST /api/v1/trusted-devices", core.Permission("devices"), trustDevice)
	app.Route("PATCH /api/v1/trusted-devices/{device_id}", core.Permission("devices"), toggleTrust)
	app.Route("GET /api/v1/approvals", core.Permission("read"), approvals)
	app.Route("POST /api/v1/approvals", core.Permission("read"), requestApproval)
	app.Route("POST /api/v1/approvals/{approval_id}/decision", core.Permission("devices"), decideApproval)
	app.Route("GET /api/v1/media-grants", core.Permission("read"), mediaGrants)
	app.Route("POST /api/v1/media-grants", core.Permission("devices"), openMedia)
	app.Route("POST /api/v1/media-grants/{grant_id}/revoke", core.Permission("devices"), closeMedia)
	app.Route("GET /api/v1/notifications", core.Permission("read"), notifications)
	app.Route("POST /api/v1/notifications/{notification_id}/read", core.Permission("read"), markRead)

	app.Route("GET /api/v1/incidents/{incident_id}/evidence", core.Permission("evidence"), evidenceList)
	app.Route("POST /api/v1/incidents/{incident_id}/evidence", core.Permission("evidence"), evidenceUpload)
	app.Route("GET /api/v1/evidence/{evidence_id}/download", core.Permission("evidence"), evidenceDownload)
	app.Route("PATCH /api/v1/evidence/{evidence_id}/hold", core.Permission("evidence"), evidenceHold)

	app.Route("GET /api/v1/integrations", core.Permission("integrations"), integrations)
	app.Route("POST /api/v1/integrations", core.Permission("integrations"), createIntegration)
	app.Route("PATCH /api/v1/integrations/{integration_id}", core.Permission("integrations"), toggleIntegration)
	app.Route("POST /api/v1/integrations/{integration_id}/events/{endpoint_id}", core.Public, integrationEvents)

	app.Route("GET /api/v1/settings/retention", core.Permission("settings"), retention)
	app.Route("PUT /api/v1/settings/retention", core.Permission("settings"), setRetention)
	app.Route("POST /api/v1/settings/retention/purge", core.Permission("settings"), purgeRetention)
	app.Route("GET /api/v1/processing-restrictions", core.Permission("settings"), listRestrictions)
	app.Route("GET /api/v1/license", core.Permission("read"), licenseState)
	app.Route("PUT /api/v1/license", core.Permission("settings"), installLicense)
	app.Route("POST /api/v1/processing-restrictions", core.Permission("settings"), addRestriction)
	app.Route("POST /api/v1/processing-restrictions/{restriction_id}/lift", core.Permission("settings"), liftRestriction)

	app.Route("GET /api/v1/audit-integrity", core.Permission("audit"), auditIntegrity)
	app.Route("POST /api/v1/audit-integrity/verify-checkpoint", core.Permission("audit"), verifyCheckpoint)
	app.Route("GET /api/v1/operations/status", core.Permission("settings"), operationsStatus)
	app.Route("GET /api/v1/metrics/prometheus", core.Public, serviceMetrics)

	app.Route("GET /api/v1/agent-releases", core.Permission("updates"), releases)
	app.Route("POST /api/v1/agent-releases", core.Permission("updates"), uploadRelease)
	app.Route("PATCH /api/v1/agent-releases/{release_id}", core.Permission("updates"), publishRelease)
	app.Route("GET /api/v1/agents/update", core.Agent, agentUpdate)
	app.Route("GET /api/v1/agents/update/{release_id}/package", core.Agent, agentPackage)
}

// ---- helpers shared by the handlers ----

// required checks a text field that must be sent but may be empty, and returns it.
func required(v *core.Check, field string, value *string, max int) string {
	if value == nil {
		v.That(false, field, "Поле обязательно")
		return ""
	}
	v.Len(field, *value, 0, max)
	return *value
}

// moment reads a date and time that must carry its time zone.
func moment(v *core.Check, field, value string) time.Time {
	parsed, err := core.ParseTime(value)
	v.That(err == nil, field, "Дата и время должны быть в формате ISO 8601 с часовым поясом")
	return parsed
}

// isoformat is a moment in UTC as permissions always stored their expiry: the fraction is written only when there is one.
func isoformat(moment time.Time) string {
	moment = moment.UTC()
	if moment.Nanosecond()/1000 == 0 {
		return moment.Format("2006-01-02T15:04:05+00:00")
	}
	return core.Stamp(moment)
}

// future accepts an expiry that lies ahead, at most a year from now, and returns it in the stored form.
func future(expires time.Time) (string, error) {
	now := time.Now()
	if !expires.After(now) || expires.After(now.Add(366*24*time.Hour)) {
		return "", core.Fail(http.StatusUnprocessableEntity, "Срок должен быть в будущем, не более одного года")
	}
	return isoformat(expires), nil
}

// bindEnabled reads the body of an on/off switch.
func bindEnabled(c *core.Ctx) (bool, error) {
	var body struct {
		Enabled *bool `json:"enabled"`
	}
	if err := c.Bind(&body); err != nil {
		return false, err
	}
	if body.Enabled == nil {
		return false, core.Invalid("enabled", "Поле обязательно")
	}
	return *body.Enabled, nil
}

// upload returns the name and the content of the file sent in the form field "file".
// At most limit+1 bytes are read, so the caller can tell a file that is too large.
func upload(c *core.Ctx, limit int64) (string, []byte, error) {
	file, header, err := c.R.FormFile("file")
	if c.R.MultipartForm != nil {
		// A large form is parsed into temporary files.
		defer func() { _ = c.R.MultipartForm.RemoveAll() }()
	}
	if err != nil {
		return "", nil, core.Invalid("file", "Поле обязательно")
	}
	defer file.Close()
	data := make([]byte, min(header.Size, limit+1))
	if _, err := io.ReadFull(file, data); err != nil {
		return "", nil, core.Fail(http.StatusBadRequest, "Не удалось прочитать файл")
	}
	return header.Filename, data, nil
}

// ---- classifiers, policy review, enforcement tests ----

func classifiers(c *core.Ctx) (any, error) { return core.Catalog, nil }

// reviewPolicy records that an administrator other than the author checked the current version of a policy.
func reviewPolicy(c *core.Ctx) (any, error) {
	var body struct {
		Version *int   `json:"version"`
		Comment string `json:"comment"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.That(body.Version != nil && *body.Version >= 1, "version", "Значение вне допустимых границ")
	v.Len("comment", body.Comment, 10, 2000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	policy, err := core.Get[core.Policy](c.Tx, "SELECT * FROM policies WHERE id=?", c.Param("policy_id"))
	if err != nil {
		return nil, err
	}
	version, err := core.Get[core.PolicyVersion](c.Tx, "SELECT * FROM policy_versions WHERE policy_id=? AND version=?", c.Param("policy_id"), *body.Version)
	if err != nil {
		return nil, err
	}
	switch {
	case policy == nil || version == nil:
		return nil, core.NotFound()
	case *body.Version != policy.Version:
		return nil, core.Fail(http.StatusConflict, "Проверьте актуальную версию")
	}
	review := core.PolicyReview{ID: core.UID(), PolicyID: policy.ID, Version: policy.Version, Reviewer: c.User.Username, Comment: body.Comment, ReviewedAt: core.Now()}
	if err := core.Insert(c.Tx, "policy_reviews", &review); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "policy.reviewed", policy.ID, core.M{"version": *body.Version, "comment": body.Comment}); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}

func enforcementTests(c *core.Ctx) (any, error) {
	t := c.Tx
	tests, err := core.Select[core.EnforcementTest](t, "SELECT * FROM enforcement_tests ORDER BY tested_at DESC LIMIT 500")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	if len(tests) == 0 {
		return out, nil
	}
	ids := make([]string, len(tests))
	for i := range tests {
		ids[i] = tests[i].EndpointID
	}
	placeholders, args := core.In(ids)
	endpoints, err := core.Select[core.Endpoint](t, "SELECT * FROM endpoints WHERE id IN ("+placeholders+")", args...)
	if err != nil {
		return nil, err
	}
	byID := make(map[string]*core.Endpoint, len(endpoints))
	for i := range endpoints {
		byID[endpoints[i].ID] = &endpoints[i]
	}
	offline, err := core.OfflineSeconds(t)
	if err != nil {
		return nil, err
	}
	clock := time.Now()
	for _, test := range tests {
		out = append(out, core.M{"id": test.ID, "endpoint_id": test.EndpointID, "mechanism": test.Mechanism, "os": test.OS, "agent_version": test.AgentVersion,
			"tested_at": test.TestedAt, "expires_at": test.ExpiresAt, "tester": test.Tester, "evidence_id": test.EvidenceID, "notes": test.Notes,
			"state": enforcementTestState(&test, byID[test.EndpointID], offline, clock)})
	}
	return out, nil
}

func enforcementTestState(test *core.EnforcementTest, endpoint *core.Endpoint, offline int, clock time.Time) string {
	expires, err := core.ParseTime(test.ExpiresAt)
	switch {
	case err != nil || !expires.After(clock):
		return "expired"
	case !core.EndpointReachable(endpoint, offline, clock):
		return "agent_unavailable"
	case endpoint.OS != test.OS || endpoint.AgentVersion != test.AgentVersion:
		return "environment_changed"
	case !endpoint.HasCapability("usb.policy"):
		return "usb_capability_unreported"
	default:
		return "current_protocol"
	}
}

// certifyEnforcement records the protocol of a physical test of the USB prohibition on one device.
// The server does not run the test: an administrator attests it and attaches the protocol as evidence.
func certifyEnforcement(c *core.Ctx) (any, error) {
	body := struct {
		EndpointID   *string `json:"endpoint_id"`
		EvidenceID   *string `json:"evidence_id"`
		ExpiresAt    string  `json:"expires_at"`
		Notes        string  `json:"notes"`
		Confirmation string  `json:"confirmation"`
		Mechanism    string  `json:"mechanism"`
	}{Mechanism: "windows.removable_storage.deny_write"}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	endpointID := required(&v, "endpoint_id", body.EndpointID, 0)
	evidenceID := required(&v, "evidence_id", body.EvidenceID, 0)
	expires := moment(&v, "expires_at", body.ExpiresAt)
	v.Len("notes", body.Notes, 30, 5000)
	v.OneOf("confirmation", body.Confirmation, "PHYSICAL_WRITE_DENIED_AND_ROLLBACK_TESTED")
	v.OneOf("mechanism", body.Mechanism, "windows.removable_storage.deny_write", "windows.removable_storage.deny_all")
	if err := v.Err(); err != nil {
		return nil, err
	}
	t := c.Tx
	endpoint, err := core.EndpointByID(t, endpointID)
	if err != nil {
		return nil, err
	}
	evidence, err := core.Get[core.Evidence](t, "SELECT id, incident_id FROM evidence WHERE id=?", evidenceID)
	if err != nil {
		return nil, err
	}
	if endpoint == nil || !endpoint.Enabled || evidence == nil {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Требуются активное устройство и сохранённый протокол испытания")
	}
	offline, err := core.OfflineSeconds(t)
	if err != nil {
		return nil, err
	}
	if !core.EndpointReachable(endpoint, offline, time.Now()) {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Требуется актуальная связь с агентом")
	}
	if endpoint.OS == "" || !endpoint.HasCapability("usb.policy") {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Агент должен сообщить ОС и локально включённую возможность usb.policy")
	}
	owner, err := core.Scalar[string](t, "SELECT endpoint_id FROM incidents WHERE id=?", evidence.IncidentID)
	if err != nil {
		return nil, err
	}
	if owner != endpoint.ID {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Протокол должен относиться к этому устройству")
	}
	expiry, err := future(expires)
	if err != nil {
		return nil, err
	}
	if expires.After(time.Now().Add(30 * 24 * time.Hour)) {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Срок испытания не более 30 дней")
	}
	// The protocol is what admits the device to Block: it must outlive retention.
	if _, err := t.Exec("UPDATE evidence SET legal_hold=? WHERE id=?", true, evidence.ID); err != nil {
		return nil, err
	}
	test := core.EnforcementTest{ID: core.UID(), EndpointID: endpoint.ID, Mechanism: body.Mechanism, OS: endpoint.OS, AgentVersion: endpoint.AgentVersion,
		TestedAt: core.Now(), ExpiresAt: expiry, Tester: c.User.Username, EvidenceID: evidence.ID, Notes: body.Notes}
	if err := core.Insert(t, "enforcement_tests", &test); err != nil {
		return nil, err
	}
	details := core.M{"endpoint_id": endpoint.ID, "evidence_id": evidence.ID, "mechanism": body.Mechanism, "confirmation": body.Confirmation}
	if err := c.Audit(c.User.Username, "enforcement.test_attested", test.ID, details); err != nil {
		return nil, err
	}
	return core.Created(core.M{"id": test.ID,
		"note": "Протокол подтверждён ответственным администратором; сервер не выполнял физическое испытание самостоятельно."}), nil
}
