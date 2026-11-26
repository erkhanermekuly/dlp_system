package mailgate

import (
	"context"
	"os"
	"regexp"
	"strconv"
	"strings"

	"universitydlp/internal/core"
)

// The relay is the mail server through which the DLP server sends on the letters the officer let go. Its account must
// be allowed to send in the name of the people of the university (Stalwart: a relay account; Postfix: a trusted
// network or a SASL login). It is set in the console («Почтовые сервисы → Проверка писем») or, by the deployment, with
// DLP_MAIL_RELAY_*: what the deployment names wins, as with the mail server of the acts.

const relayKey = "mail_relay"

// relaySetting is the relay as the console keeps it. The password is kept encrypted with the key of the evidence and
// never given back: the console only learns whether one is set.
type relaySetting struct {
	Host           string `json:"host"`
	Port           int    `json:"port"`
	Security       string `json:"security"` // starttls | tls | none
	Username       string `json:"username"`
	PasswordSealed string `json:"password_sealed"`
}

var relayHost = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)

func relayFromEnvironment() bool { return strings.TrimSpace(os.Getenv("DLP_MAIL_RELAY_HOST")) != "" }

// environmentRelay is the relay the deployment names.
func environmentRelay() core.SMTPAccount {
	password := os.Getenv("DLP_MAIL_RELAY_PASSWORD")
	if file := os.Getenv("DLP_MAIL_RELAY_PASSWORD_FILE"); password == "" && file != "" {
		if content, err := os.ReadFile(file); err == nil {
			password = strings.TrimSpace(string(content))
		}
	}
	if password == "" {
		password = core.SecretValue("mail_relay_password")
	}
	mode := strings.ToLower(strings.TrimSpace(os.Getenv("DLP_MAIL_RELAY_TLS")))
	if mode != "tls" && mode != "none" {
		mode = "starttls"
	}
	port, err := strconv.Atoi(os.Getenv("DLP_MAIL_RELAY_PORT"))
	if err != nil || port < 1 || port > 65535 {
		port = map[string]int{"tls": 465, "starttls": 587, "none": 25}[mode]
	}
	return core.SMTPAccount{Host: strings.TrimSpace(os.Getenv("DLP_MAIL_RELAY_HOST")), Port: port, Security: mode,
		Username: strings.TrimSpace(os.Getenv("DLP_MAIL_RELAY_USERNAME")), Password: password}
}

func readRelay(t *core.Tx) (relaySetting, error) {
	out := relaySetting{Port: 587, Security: "starttls"}
	raw, found, err := core.GetSetting(t, relayKey)
	if err != nil || !found {
		return out, err
	}
	err = raw.Decode(&out)
	return out, err
}

func (r relaySetting) account() core.SMTPAccount {
	password := ""
	if r.PasswordSealed != "" {
		if key, err := core.EvidenceKey(); err == nil {
			if plain, err := core.Decrypt(key, []byte(r.PasswordSealed)); err == nil {
				password = string(plain)
			}
		}
	}
	return core.SMTPAccount{Host: strings.TrimSpace(r.Host), Port: r.Port, Security: r.Security, Username: r.Username, Password: password}
}

// relayConfiguration is the relay in force; without a host there is none, and the letters let go wait. It is read
// when it is needed, so every server of the installation sends through what the console holds now.
func relayConfiguration(t *core.Tx) core.SMTPAccount {
	if relayFromEnvironment() {
		return environmentRelay()
	}
	setting, err := readRelay(t)
	if err != nil {
		return core.SMTPAccount{}
	}
	return setting.account()
}

func relayJSON(setting relaySetting) core.M {
	out := core.M{"host": setting.Host, "port": setting.Port, "security": setting.Security, "username": setting.Username,
		"password_set": setting.PasswordSealed != "", "environment": relayFromEnvironment()}
	if relayFromEnvironment() {
		// The deployment names the relay: the console shows it, and its own setting waits until the deployment does not.
		named := environmentRelay()
		out["host"], out["port"], out["security"], out["username"], out["password_set"] = named.Host, named.Port, named.Security, named.Username, named.Password != ""
	}
	return out
}

func getRelay(c *core.Ctx) (any, error) {
	setting, err := readRelay(c.Tx)
	if err != nil {
		return nil, err
	}
	return relayJSON(setting), nil
}

// putRelay sets the relay. The letters let go leave through it with what they hold, so a password confirms the change
// as it confirms other changes of where data may go.
func putRelay(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	stored, err := readRelay(c.Tx)
	if err != nil {
		return nil, err
	}
	body := struct {
		Host          string `json:"host"`
		Port          int    `json:"port"`
		Security      string `json:"security"`
		Username      string `json:"username"`
		Password      string `json:"password"`
		ClearPassword bool   `json:"clear_password"`
	}{Port: 587, Security: "starttls"}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	body.Host, body.Username = strings.TrimSpace(body.Host), strings.TrimSpace(body.Username)
	v.That(body.Host == "" || relayHost.MatchString(body.Host), "host", "Укажите имя или адрес почтового сервера")
	v.Range("port", body.Port, 1, 65535)
	v.OneOf("security", body.Security, "starttls", "tls", "none")
	v.Len("username", body.Username, 0, 200)
	v.Len("password", body.Password, 0, 500)
	if err := v.Err(); err != nil {
		return nil, err
	}
	setting := relaySetting{Host: body.Host, Port: body.Port, Security: body.Security, Username: body.Username, PasswordSealed: stored.PasswordSealed}
	switch {
	// Without a server, or without a login, there is no password to keep.
	case body.ClearPassword || body.Host == "" || body.Username == "":
		setting.PasswordSealed = ""
	case body.Password != "":
		key, err := core.EvidenceKey()
		if err != nil {
			return nil, err
		}
		sealed, err := core.Encrypt(key, []byte(body.Password))
		if err != nil {
			return nil, err
		}
		setting.PasswordSealed = string(sealed)
	}
	if err := core.PutSetting(c.Tx, relayKey, setting); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "settings.mail_relay_changed", "", core.M{"host": setting.Host, "port": setting.Port, "security": setting.Security,
		"username": setting.Username, "password_changed": body.Password != "" || body.ClearPassword}); err != nil {
		return nil, err
	}
	// The letters that waited for a relay leave at once.
	app := c.App
	c.AfterCommit(func() { app.Go(func() { RunOnce(context.Background(), app, false) }) })
	return relayJSON(setting), nil
}

// checkRelay tells whether the relay in force answers, encrypts the connection and takes the account. No letter is
// sent. The database is let go meanwhile: a mail server may take half a minute to answer.
func checkRelay(c *core.Ctx) (any, error) {
	account := relayConfiguration(c.Tx)
	if account.Host == "" {
		return nil, core.Invalid("", "Почтовый сервер для отправки выпущенных писем не задан")
	}
	if err := c.Tx.Commit(); err != nil {
		return nil, err
	}
	c.Tx = nil
	problem := core.SMTPCheck(account)
	var begin error
	if c.Tx, begin = c.App.DB.Begin(); begin != nil {
		return nil, begin
	}
	result := core.M{"ok": problem == nil}
	if problem != nil {
		result["error"] = core.MailProblem(problem)
	}
	if err := c.Audit(c.User.Username, "settings.mail_relay_checked", "", core.M{"host": account.Host, "ok": problem == nil}); err != nil {
		return nil, err
	}
	return result, nil
}
