package core

import (
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Optional e-mail delivery of incident warnings. Disabled unless DLP_SMTP_HOST is set. A message carries
// only what an analyst needs to open the incident: number, rule name, severity, computer and department.
// No file names, paths or document content. Delivery runs in the background so intake never waits for the mail server.

var severityLabel = map[string]string{"low": "Низкий", "medium": "Средний", "high": "Высокий", "critical": "Критический"}

type mailConfig struct {
	host, sender, username, password, minimum, consoleURL string
	port                                                  int
	recipients                                            []string
	startTLS                                              bool
	security                                              string // starttls | tls | none
}

// SMTPAccount is a mail server and the account a program sends letters through. Without a user name the server is not
// logged in to: it takes the letters of the DLP server by its address in the network.
type SMTPAccount struct {
	Host     string
	Port     int
	Security string // starttls | tls (encrypted from the first byte) | none
	Username string
	Password string
}

// MailSecurity names how the connection to a mail server is encrypted. A setting saved before the choice existed has
// none: port 465 is encrypted from its first byte, another port by STARTTLS when that was ticked.
func MailSecurity(security string, startTLS bool, port int) string {
	switch security {
	case "starttls", "tls", "none":
		return security
	}
	switch {
	case port == 465:
		return "tls"
	case startTLS:
		return "starttls"
	}
	return "none"
}

// SMTPOpen connects to a mail server as a program that sends letters does: the connection, its encryption and the
// login. The whole conversation, the letter included, must end within patience.
func SMTPOpen(account SMTPAccount, patience time.Duration) (*smtp.Client, error) {
	address := net.JoinHostPort(account.Host, strconv.Itoa(account.Port))
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	secure := &tls.Config{ServerName: account.Host, MinVersion: tls.VersionTLS12}
	var connection net.Conn
	var err error
	if account.Security == "tls" {
		// SMTPS: the connection is encrypted from its first byte (Mail.ru, Yandex and others take letters so).
		connection, err = tls.DialWithDialer(dialer, "tcp", address, secure)
	} else {
		connection, err = dialer.Dial("tcp", address)
	}
	if err != nil {
		return nil, err
	}
	_ = connection.SetDeadline(time.Now().Add(patience))
	client, err := smtp.NewClient(connection, account.Host)
	if err != nil {
		connection.Close()
		return nil, err
	}
	if account.Security == "starttls" {
		if err := client.StartTLS(secure); err != nil {
			client.Close()
			return nil, err
		}
	}
	if account.Username != "" {
		if err := client.Auth(smtp.PlainAuth("", account.Username, account.Password, account.Host)); err != nil {
			client.Close()
			return nil, err
		}
	}
	return client, nil
}

// SMTPCheck tells whether a mail server answers, encrypts the connection as asked and takes the account. No letter is
// sent.
func SMTPCheck(account SMTPAccount) error {
	client, err := SMTPOpen(account, 30*time.Second)
	if err != nil {
		return err
	}
	defer client.Close()
	return client.Quit()
}

// MailServer is the mail server the administrator set in the console («Почтовые сервисы»). It is used only while
// the environment of the server names none (DLP_SMTP_HOST): an installation configured by its deployment keeps that.
type MailServer struct {
	Host       string
	Port       int
	From       string
	Username   string
	Password   string
	StartTLS   bool
	Security   string // starttls | tls | none; empty: by StartTLS and the port, as before the choice existed
	Recipients []string
	Minimum    string
}

var consoleMail atomic.Pointer[MailServer]

// SetMailServer puts the mail server of the console in force (nil: none).
func SetMailServer(server *MailServer) { consoleMail.Store(server) }

// MailFromEnvironment: the deployment names the mail server, the console settings are not used.
func MailFromEnvironment() bool { return strings.TrimSpace(os.Getenv("DLP_SMTP_HOST")) != "" }

func mailConfiguration() mailConfig {
	if server := consoleMail.Load(); !MailFromEnvironment() && server != nil && strings.TrimSpace(server.Host) != "" {
		minimum := strings.ToLower(server.Minimum)
		if _, known := severityRank[minimum]; !known {
			minimum = "high"
		}
		port := server.Port
		if port <= 0 {
			port = 587
		}
		return mailConfig{host: strings.TrimSpace(server.Host), port: port, sender: strings.TrimSpace(server.From), recipients: server.Recipients,
			username: strings.TrimSpace(server.Username), password: server.Password, startTLS: server.StartTLS, minimum: minimum,
			security: MailSecurity(server.Security, server.StartTLS, port), consoleURL: strings.TrimRight(os.Getenv("DLP_PUBLIC_URL"), "/")}
	}
	password := os.Getenv("DLP_SMTP_PASSWORD")
	if file := os.Getenv("DLP_SMTP_PASSWORD_FILE"); password == "" && file != "" {
		if content, err := os.ReadFile(file); err == nil {
			password = strings.TrimSpace(string(content))
		}
	}
	if password == "" {
		password = SecretValue("smtp_password")
	}
	minimum := strings.ToLower(os.Getenv("DLP_SMTP_MIN_SEVERITY"))
	if _, known := severityRank[minimum]; !known {
		minimum = "high"
	}
	port, err := strconv.Atoi(os.Getenv("DLP_SMTP_PORT"))
	if err != nil {
		port = 587
	}
	var recipients []string
	for _, address := range strings.Split(os.Getenv("DLP_SMTP_TO"), ",") {
		if address = strings.TrimSpace(address); address != "" {
			recipients = append(recipients, address)
		}
	}
	startTLS := strings.ToLower(os.Getenv("DLP_SMTP_STARTTLS"))
	return mailConfig{
		host: strings.TrimSpace(os.Getenv("DLP_SMTP_HOST")), port: port, sender: strings.TrimSpace(os.Getenv("DLP_SMTP_FROM")),
		recipients: recipients, username: strings.TrimSpace(os.Getenv("DLP_SMTP_USERNAME")), password: password,
		startTLS: startTLS == "" || startTLS == "true", minimum: minimum, consoleURL: strings.TrimRight(os.Getenv("DLP_PUBLIC_URL"), "/"),
		security: MailSecurity("", startTLS == "" || startTLS == "true", port),
	}
}

func (c mailConfig) enabled() bool { return c.host != "" && c.sender != "" && len(c.recipients) > 0 }

// canSend: the mail server is configured, whoever the recipients are.
func (c mailConfig) canSend() bool { return c.host != "" && c.sender != "" }

var mail = struct {
	sync.Mutex
	queue                 chan M
	started               bool
	pending               int
	sent, failed, dropped int
	lastError             string
	lastSentAt            any
}{queue: make(chan M, 1000)}

// MailStatus describes the mail channel for the diagnostics page.
func MailStatus() M {
	config := mailConfiguration()
	mail.Lock()
	defer mail.Unlock()
	source := ""
	switch {
	case MailFromEnvironment():
		source = "environment"
	case config.host != "":
		source = "console"
	}
	return M{"enabled": config.enabled(), "source": source, "minimum_severity": config.minimum, "recipients": len(config.recipients), "starttls": config.startTLS,
		"security": config.security,
		"queued":   len(mail.queue), "sent": mail.sent, "failed": mail.failed, "dropped": mail.dropped, "last_error": mail.lastError, "last_sent_at": mail.lastSentAt}
}

func field(incident M, key string) string {
	value, _ := incident[key].(string)
	return value
}

var protocolLabel = map[string]string{"rdp": "удалённый рабочий стол (RDP)", "console": "консоль сервера", "ssh": "SSH"}

func compose(config mailConfig, incident M) []byte {
	severity := field(incident, "severity")
	label, known := severityLabel[severity]
	if !known {
		label = severity
	}
	subject := Truncate(fmt.Sprintf("[DLP] %s: %s — %s", label, field(incident, "number"), field(incident, "title")), 200)
	lines := []string{
		"Инцидент " + field(incident, "number"),
		"Политика: " + field(incident, "title"),
		"Критичность: " + label,
		"Компьютер: " + field(incident, "hostname"),
		"Подразделение: " + field(incident, "department"),
		"Зарегистрирован (UTC): " + field(incident, "created_at"),
		"",
		"Срабатывание правила требует проверки и не подтверждает утечку.",
	}
	if field(incident, "kind") == "notice" {
		// A notice for named people (the head of information security about an emergency account, PV-06).
		subject = Truncate(field(incident, "subject"), 200)
		lines, _ = incident["lines"].([]string)
	}
	if field(incident, "kind") == "session" {
		// A logon to a protected server, or a recording that stopped answering. Who and where only: no content.
		protocol, known := protocolLabel[field(incident, "protocol")]
		if !known {
			protocol = field(incident, "protocol")
		}
		from := field(incident, "client_address")
		if name := field(incident, "client_name"); name != "" {
			from = strings.TrimSpace(name + " " + from)
		}
		if from == "" {
			from = "—"
		}
		subject = Truncate(fmt.Sprintf("[DLP] %s: %s — %s", field(incident, "title"), field(incident, "hostname"), field(incident, "username")), 200)
		lines = []string{
			field(incident, "title") + " (сеанс " + field(incident, "number") + ")",
			"Сервер: " + field(incident, "hostname"),
			"Учётная запись: " + field(incident, "username"),
			"Способ входа: " + protocol,
			"Откуда: " + from,
			"Начало сеанса (UTC): " + field(incident, "started_at"),
			"",
			field(incident, "note"),
		}
	}
	if config.consoleURL != "" {
		lines = append(lines, "Откройте консоль DLP: "+config.consoleURL)
	}
	clean := func(value string) string { return strings.NewReplacer("\r", " ", "\n", " ").Replace(value) }
	header := "From: " + clean(config.sender) + "\r\nTo: " + clean(strings.Join(config.recipients, ", ")) +
		"\r\nSubject: " + mime.QEncoding.Encode("utf-8", clean(subject)) +
		"\r\nDate: " + time.Now().Format(time.RFC1123Z) + "\r\nMIME-Version: 1.0\r\n"
	text := strings.Join(lines, "\r\n") + "\r\n"
	attachments, _ := incident["attachments"].([]MailAttachment)
	if len(attachments) == 0 {
		return []byte(header + "Content-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + text)
	}
	// A letter with documents: the text, then each file in base64.
	boundary := "dlp-" + UID()
	var out strings.Builder
	out.WriteString(header + "Content-Type: multipart/mixed; boundary=\"" + boundary + "\"\r\n\r\n")
	out.WriteString("--" + boundary + "\r\nContent-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n" + text)
	for _, file := range attachments {
		name := mime.QEncoding.Encode("utf-8", clean(file.Name))
		out.WriteString("--" + boundary + "\r\nContent-Type: " + clean(file.ContentType) + "; name=\"" + name + "\"\r\n" +
			"Content-Disposition: attachment; filename=\"" + name + "\"\r\nContent-Transfer-Encoding: base64\r\n\r\n")
		encoded := base64.StdEncoding.EncodeToString(file.Data)
		for len(encoded) > 76 {
			out.WriteString(encoded[:76] + "\r\n")
			encoded = encoded[76:]
		}
		out.WriteString(encoded + "\r\n")
	}
	out.WriteString("--" + boundary + "--\r\n")
	return []byte(out.String())
}

// MailAttachment is a file sent with a letter (the act of an incident, for one).
type MailAttachment struct {
	Name        string
	ContentType string
	Data        []byte
}

func deliver(config mailConfig, message []byte) error {
	client, err := SMTPOpen(SMTPAccount{Host: config.host, Port: config.port, Security: config.security, Username: config.username, Password: config.password}, 30*time.Second)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.Mail(config.sender); err != nil {
		return err
	}
	for _, recipient := range config.recipients {
		if err := client.Rcpt(recipient); err != nil {
			return err
		}
	}
	writer, err := client.Data()
	if err != nil {
		return err
	}
	if _, err := writer.Write(message); err != nil {
		return err
	}
	if err := writer.Close(); err != nil {
		return err
	}
	return client.Quit()
}

func mailWorker() {
	for incident := range mail.queue {
		config := mailConfiguration()
		if to, named := incident["to"].([]string); named && len(to) > 0 {
			config.recipients = to
		}
		done, _ := incident["done"].(func(error))
		if !config.enabled() {
			if done != nil {
				done(errMailOff)
			}
			mail.Lock()
			mail.pending--
			mail.Unlock()
			continue
		}
		err := deliver(config, compose(config, incident))
		if done != nil {
			done(err)
		}
		mail.Lock()
		mail.pending--
		if err != nil {
			// The mail server is external: record the failure, keep serving. The console reads the reason; the address
			// and the words of the server stay out of the log, which keeps the kind and the code of the answer.
			mail.failed++
			mail.lastError = MailProblem(err)
			slog.Warn("incident e-mail was not delivered", "kind", fmt.Sprintf("%T", err), "code", smtpCode(err))
		} else {
			mail.sent++
			mail.lastSentAt = Now()
			mail.lastError = ""
		}
		mail.Unlock()
	}
}

// MailSessionNotice queues a letter about a logon to a protected server (or a recording that was interrupted).
// It goes to the same recipients as incident warnings and does not depend on their severity threshold: the
// recording rules decide whether such letters are sent.
func MailSessionNotice(notice M) bool {
	notice["kind"] = "session"
	return queueMail(notice)
}

func queueMail(message M) bool {
	config := mailConfiguration()
	if to, named := message["to"].([]string); named && len(to) > 0 {
		if !config.canSend() {
			return false
		}
	} else if !config.enabled() {
		return false
	}
	mail.Lock()
	defer mail.Unlock()
	if !mail.started {
		mail.started = true
		go mailWorker()
	}
	select {
	case mail.queue <- message:
		mail.pending++
		return true
	default:
		mail.dropped++
		return false
	}
}

// MailNotice queues a letter to named recipients (or, when to is empty, to the recipients of incident warnings).
func MailNotice(to []string, subject string, lines []string) bool {
	return queueMail(M{"kind": "notice", "to": to, "subject": subject, "lines": lines})
}

// errMailOff is what done hears when the mail server was switched off between queueing and sending.
var errMailOff = fmt.Errorf("mail is not configured")

// MailDocument queues a letter with files to named recipients (or, when to is empty, to the recipients of incident
// warnings); done hears how the delivery ended (nil: the mail server took it). False: nothing was queued (no mail
// server, nobody to write to, or the queue is full) and done is not called.
func MailDocument(to []string, subject string, lines []string, files []MailAttachment, done func(error)) bool {
	return queueMail(M{"kind": "notice", "to": to, "subject": subject, "lines": lines, "attachments": files, "done": done})
}

// MailRecipients are the recipients of incident warnings in force (DLP_SMTP_TO or the console).
func MailRecipients() []string { return append([]string(nil), mailConfiguration().recipients...) }

// MailCanSend: a mail server and a sender are configured.
func MailCanSend() bool { return mailConfiguration().canSend() }

// SendTestMail delivers a letter at once, without the queue, so that the administrator sees whether the mail server
// takes it. The request must not hold the database meanwhile: delivery may take up to 45 seconds.
func SendTestMail(to []string, subject string, lines []string) error {
	config := mailConfiguration()
	if !config.canSend() {
		return errMailOff
	}
	config.recipients = to
	err := deliver(config, compose(config, M{"kind": "notice", "subject": subject, "lines": lines}))
	// The letter of the check counts with the others: the console shows whether the last letter went.
	mail.Lock()
	defer mail.Unlock()
	if err != nil {
		mail.failed++
		mail.lastError = MailProblem(err)
	} else {
		mail.sent++
		mail.lastSentAt = Now()
		mail.lastError = ""
	}
	return err
}

// MailNotify queues a warning about a newly opened incident. It reports whether the warning was queued.
func MailNotify(incident M) bool {
	config := mailConfiguration()
	if !config.enabled() || severityRank[field(incident, "severity")] < severityRank[config.minimum] {
		return false
	}
	return queueMail(incident)
}

// MailIdle waits until every queued warning was handled; false when the time ran out first.
func MailIdle(timeout time.Duration) bool {
	deadline := time.Now().Add(timeout)
	for {
		mail.Lock()
		pending := mail.pending
		mail.Unlock()
		if pending == 0 {
			return true
		}
		if time.Now().After(deadline) {
			return false
		}
		time.Sleep(50 * time.Millisecond)
	}
}
