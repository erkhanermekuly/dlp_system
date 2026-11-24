package incidentdoc

import (
	"errors"
	"net/textproto"
	"regexp"
	"strconv"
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
	Recipients     []string `json:"recipients"`
	Minimum        string   `json:"minimum_severity"`
}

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
		Recipients: m.Recipients, Minimum: m.Minimum}
}

func mailServerJSON(m mailServer) core.M {
	return core.M{"host": m.Host, "port": m.Port, "from": m.From, "username": m.Username, "password_set": m.PasswordSealed != "",
		"starttls": m.StartTLS, "recipients": m.Recipients, "minimum_severity": m.Minimum,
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
		StartTLS: body.StartTLS, Recipients: recipients, Minimum: body.Minimum}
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
		"username": server.Username, "password_changed": body.Password != "" || body.ClearPassword, "recipients": server.Recipients}); err != nil {
		return nil, err
	}
	c.AfterCommit(func() { core.SetMailServer(server.inForce()) })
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
		result["error"] = mailProblem(err)
	}
	if err := c.Audit(c.User.Username, "settings.mail_server_tested", "", core.M{"to": to[0], "sent": result["sent"]}); err != nil {
		return nil, err
	}
	return result, nil
}

// mailProblem tells the administrator what went wrong without the text of the mail server (it may echo addresses):
// only the code of its answer and the enhanced status («535 5.7.8»), which name the reason exactly.
func mailProblem(err error) string {
	text := strings.ToLower(err.Error())
	code := smtpCode(err)
	answered := func(problem string) string {
		if code == "" {
			return problem
		}
		return problem + " (ответ сервера: " + code + ")"
	}
	switch {
	case strings.Contains(text, "not configured"):
		return "Почтовый сервер не задан"
	case code == "" && (strings.Contains(text, "connection refused") || strings.Contains(text, "no such host") || strings.Contains(text, "i/o timeout") ||
		strings.Contains(text, "connectex") || strings.Contains(text, "dial")):
		return "Почтовый сервер не отвечает: проверьте адрес, порт и доступность из сети сервера DLP"
	case strings.Contains(text, "doesn't support auth"):
		return "Почтовый сервер не предлагает вход по паролю на этом порту: попробуйте порт 465 (SSL) или узнайте у администратора почты, через какой порт программы отправляют письма"
	case strings.Contains(text, "unencrypted connection"):
		return "Пароль не передаётся по незашифрованному соединению: включите STARTTLS или используйте порт 465"
	// Before the words about authentication: «certificate signed by unknown authority» is about TLS, not a password.
	case code == "" && (strings.Contains(text, "tls") || strings.Contains(text, "certificate") || strings.Contains(text, "x509")):
		return "Не удалось установить защищённое соединение (STARTTLS): проверьте сертификат сервера или отключите STARTTLS для внутреннего сервера"
	case strings.HasPrefix(code, "535") || strings.HasPrefix(code, "534") || (code == "" && strings.Contains(text, "auth")):
		return answered("Почтовый сервер не принял учётную запись или пароль")
	case strings.HasPrefix(code, "550") || strings.HasPrefix(code, "553") || strings.HasPrefix(code, "554") || strings.Contains(text, "relay"):
		return answered("Почтовый сервер отказался принять письмо для этого адреса (запрет пересылки или неверный отправитель)")
	case code != "":
		return answered("Почтовый сервер не принял письмо")
	}
	return "Письмо не отправлено: " + core.Truncate(err.Error(), 200)
}

var enhancedStatus = regexp.MustCompile(`^[245]\.\d{1,3}\.\d{1,3}$`)

// smtpCode is the code of the mail server's answer with its enhanced status, without the words that follow.
func smtpCode(err error) string {
	var reply *textproto.Error
	if !errors.As(err, &reply) {
		return ""
	}
	code := strconv.Itoa(reply.Code)
	if words := strings.Fields(reply.Msg); len(words) > 0 && enhancedStatus.MatchString(words[0]) {
		code += " " + words[0]
	}
	return code
}
