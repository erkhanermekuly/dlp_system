package incidentdoc

import (
	"regexp"
	"strings"

	"universitydlp/internal/core"
)

// mailServer is the mail server set in the console. The password is kept encrypted with the key of the evidence and
// never given back: the console only learns whether one is set.
type mailServer struct {
	Host           string   `json:"host"`
	Port           int      `json:"port"`
	From           string   `json:"from"`
	Username       string   `json:"username"`
	PasswordSealed string   `json:"password_sealed"`
	StartTLS       bool     `json:"starttls"`
	// How the connection is encrypted: starttls, tls (from the first byte) or none. A setting saved before the choice
	// existed has none and is read by StartTLS and the port.
	Security string `json:"security"`
	// The mail service the officer chose in the console («Почтовые сервисы»): the console shows which one is connected.
	Service    string   `json:"service"`
	Recipients []string `json:"recipients"`
	Minimum    string   `json:"minimum_severity"`
}

var serviceShape = regexp.MustCompile(`^[a-z0-9_-]{0,30}$`)

func readMailServer(t *core.Tx) (mailServer, error) {
	out := mailServer{Port: 587, StartTLS: true, Recipients: []string{}, Minimum: "high"}
	raw, found, err := core.GetSetting(t, mailServerKey)
	if err != nil || !found {
		return out, err
	}
	err = raw.Decode(&out)
	if out.Recipients == nil {
		out.Recipients = []string{}
	}
	out.Security = core.MailSecurity(out.Security, out.StartTLS, out.Port)
	return out, err
}

// inForce is the mail server as core sends with it; nil when none is set.
func (m mailServer) inForce() *core.MailServer {
	if strings.TrimSpace(m.Host) == "" {
		return nil
	}
	password := ""
	if m.PasswordSealed != "" {
		if key, err := core.EvidenceKey(); err == nil {
			if plain, err := core.Decrypt(key, []byte(m.PasswordSealed)); err == nil {
				password = string(plain)
			}
		}
	}
	return &core.MailServer{Host: m.Host, Port: m.Port, From: m.From, Username: m.Username, Password: password, StartTLS: m.StartTLS,
		Security: m.Security, Recipients: m.Recipients, Minimum: m.Minimum}
}

func mailServerJSON(m mailServer) core.M {
	return core.M{"host": m.Host, "port": m.Port, "from": m.From, "username": m.Username, "password_set": m.PasswordSealed != "",
		"starttls": m.StartTLS, "security": core.MailSecurity(m.Security, m.StartTLS, m.Port), "service": m.Service,
		"recipients": m.Recipients, "minimum_severity": m.Minimum,
		// The deployment names the server (DLP_SMTP_*): these settings wait until it does not.
		"environment": core.MailFromEnvironment(), "status": core.MailStatus()}
}

func getMailServer(c *core.Ctx) (any, error) {
	server, err := readMailServer(c.Tx)
	if err != nil {
		return nil, err
	}
	return mailServerJSON(server), nil
}

func putMailServer(c *core.Ctx) (any, error) {
	stored, err := readMailServer(c.Tx)
	if err != nil {
		return nil, err
	}
	body := struct {
		Host          string   `json:"host"`
		Port          int      `json:"port"`
		From          string   `json:"from"`
		Username      string   `json:"username"`
		Password      string   `json:"password"`
		ClearPassword bool     `json:"clear_password"`
		StartTLS      bool     `json:"starttls"`
		Security      string   `json:"security"`
		Service       string   `json:"service"`
		Recipients    []string `json:"recipients"`
		Minimum       string   `json:"minimum_severity"`
	}{Port: 587, StartTLS: true, Minimum: "high"}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	body.Host, body.From, body.Username = strings.TrimSpace(body.Host), strings.TrimSpace(body.From), strings.TrimSpace(body.Username)
	v.That(body.Host == "" || hostShape.MatchString(body.Host), "host", "Укажите имя или адрес почтового сервера")
	v.Range("port", body.Port, 1, 65535)
	v.That(body.Host == "" || emailShape.MatchString(body.From), "from", "Укажите адрес отправителя, например dlp@kaztbu.edu.kz")
	v.Len("username", body.Username, 0, 200)
	v.Len("password", body.Password, 0, 500)
	// The encryption is named, or follows STARTTLS and the port as it did before it could be named.
	if body.Security != "" {
		v.OneOf("security", body.Security, "starttls", "tls", "none")
	}
	security := core.MailSecurity(body.Security, body.StartTLS, body.Port)
	v.That(serviceShape.MatchString(body.Service), "service", "Неизвестный почтовый сервис")
	recipients := checkAddresses(&v, "recipients", body.Recipients)
	// The security officer sets up their own mail: the letters come to that address unless others are named.
	if len(recipients) == 0 && body.Host != "" && emailShape.MatchString(body.From) {
		recipients = []string{body.From}
	}
	_, known := severities[body.Minimum]
	v.That(known, "minimum_severity", "Критичность: low, medium, high или critical")
	if err := v.Err(); err != nil {
		return nil, err
	}
	server := mailServer{Host: body.Host, Port: body.Port, From: body.From, Username: body.Username, PasswordSealed: stored.PasswordSealed,
		StartTLS: security == "starttls", Security: security, Service: body.Service, Recipients: recipients, Minimum: body.Minimum}
	if body.Host == "" {
		server.Service = ""
	}
	switch {
	case body.ClearPassword || body.Host == "":
		server.PasswordSealed = ""
	case body.Password != "":
		key, err := core.EvidenceKey()
		if err != nil {
			return nil, err
		}
		sealed, err := core.Encrypt(key, []byte(body.Password))
		if err != nil {
			return nil, err
		}
		server.PasswordSealed = string(sealed)
	}
	if err := core.PutSetting(c.Tx, mailServerKey, server); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "settings.mail_server_changed", "", core.M{"host": server.Host, "port": server.Port, "from": server.From,
		"username": server.Username, "password_changed": body.Password != "" || body.ClearPassword, "recipients": server.Recipients,
		"security": server.Security, "service": server.Service}); err != nil {
		return nil, err
	}
	c.AfterCommit(func() { putInForce(func() { core.SetMailServer(server.inForce()) }) })
	return mailServerJSON(server), nil
}

// testMailServer sends a letter at once and says what the mail server answered. The database is let go meanwhile.
func testMailServer(c *core.Ctx) (any, error) {
	body := struct {
		To string `json:"to"`
	}{}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	to := checkAddresses(&v, "to", []string{body.To})
	v.That(len(to) == 1, "to", "Укажите адрес, на который отправить проверочное письмо")
	if err := v.Err(); err != nil {
		return nil, err
	}
	if err := c.Tx.Commit(); err != nil {
		return nil, err
	}
	c.Tx = nil
	err := core.SendTestMail(to, "[DLP] Проверочное письмо", []string{
		"Это проверочное письмо системы University DLP.",
		"Если оно дошло, акты об инцидентах и оповещения будут приходить на этот адрес.",
	})
	var begin error
	if c.Tx, begin = c.App.DB.Begin(); begin != nil {
		return nil, begin
	}
	result := core.M{"sent": err == nil}
	if err != nil {
		result["error"] = core.MailProblem(err)
	}
	if err := c.Audit(c.User.Username, "settings.mail_server_tested", "", core.M{"to": to[0], "sent": result["sent"]}); err != nil {
		return nil, err
	}
	return result, nil
}
