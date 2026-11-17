package console

import (
	"encoding/base64"
	"strings"

	"universitydlp/internal/core"
)

// Certificates of the agents for mutual TLS (ТЗ 2.1, AG-03): issue and renewal by the agent, the mode and the reset
// of a certificate by the officer.

func registerCertificates(app *core.App) {
	app.Route("POST /api/v1/agents/certificate", core.Agent, agentCertificate)
	app.Route("GET /api/v1/settings/agent-mtls", core.Permission("settings"), getAgentMTLS)
	app.Route("PUT /api/v1/settings/agent-mtls", core.Permission("settings"), putAgentMTLS)
	app.Route("POST /api/v1/endpoints/{endpoint_id}/certificate/reset", core.Permission("devices"), resetCertificate)
}

// agentCertificate signs the certificate request of the agent. The first certificate is asked for with the token of
// the agent; a renewal is asked for over a connection that presents the current one (checked by core.Agent).
func agentCertificate(c *core.Ctx) (any, error) {
	var body struct {
		CSR string `json:"csr"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(body.CSR))
	if err != nil || len(der) == 0 || len(der) > 16<<10 {
		return nil, core.Invalid("csr", "Запрос сертификата передаётся в base64 (DER)")
	}
	certificate, fingerprint, expires, err := core.IssueAgentCertificate(c.Tx, c.Endpoint, der)
	if err != nil {
		return nil, err
	}
	renewed := c.Endpoint.CertSHA256 != ""
	if _, err := c.Tx.Exec("UPDATE endpoints SET cert_sha256=?, cert_expires_at=? WHERE id=?", fingerprint, expires, c.Endpoint.ID); err != nil {
		return nil, err
	}
	action := "agent.certificate_issued"
	if renewed {
		action = "agent.certificate_renewed"
	}
	if err := c.Audit("agent:"+c.Endpoint.ID, action, c.Endpoint.ID, core.M{"hostname": c.Endpoint.Hostname, "sha256": fingerprint, "expires_at": expires}); err != nil {
		return nil, err
	}
	authority, err := core.AgentCA(c.Tx)
	if err != nil {
		return nil, err
	}
	return core.M{"certificate": certificate, "ca": authority.PEM, "sha256": fingerprint, "expires_at": expires}, nil
}

func mtlsState(c *core.Ctx) (core.M, error) {
	mode, err := core.AgentMTLSMode(c.Tx)
	if err != nil {
		return nil, err
	}
	total, err := core.Scalar[int](c.Tx, "SELECT count(*) FROM endpoints WHERE registered=? AND enabled=?", true, true)
	if err != nil {
		return nil, err
	}
	with, err := core.Scalar[int](c.Tx, "SELECT count(*) FROM endpoints WHERE registered=? AND enabled=? AND cert_sha256<>'' AND cert_expires_at>?", true, true, core.Now())
	if err != nil {
		return nil, err
	}
	authority, err := core.AgentCA(c.Tx)
	if err != nil {
		return nil, err
	}
	return core.M{"mode": mode, "agents": total, "with_certificate": with, "ca": authority.PEM}, nil
}

func getAgentMTLS(c *core.Ctx) (any, error) { return mtlsState(c) }

func putAgentMTLS(c *core.Ctx) (any, error) {
	var body struct {
		Mode string `json:"mode"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.OneOf("mode", body.Mode, "off", "optional", "required")
	if err := v.Err(); err != nil {
		return nil, err
	}
	if err := core.PutSetting(c.Tx, "agent_mtls", body.Mode); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "settings.agent_mtls", "agent_mtls", core.M{"mode": body.Mode}); err != nil {
		return nil, err
	}
	return mtlsState(c)
}

// resetCertificate forgets the certificate of an agent (lost, expired, computer reinstalled): the agent asks for a new
// one with its token, also when certificates are required.
func resetCertificate(c *core.Ctx) (any, error) {
	endpoint, err := core.EndpointByID(c.Tx, c.Param("endpoint_id"))
	if err != nil {
		return nil, err
	}
	if endpoint == nil {
		return nil, core.NotFound()
	}
	if _, err := c.Tx.Exec("UPDATE endpoints SET cert_sha256='', cert_expires_at='' WHERE id=?", endpoint.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "agent.certificate_reset", endpoint.ID, core.M{"hostname": endpoint.Hostname}); err != nil {
		return nil, err
	}
	return core.M{"reset": true}, nil
}
