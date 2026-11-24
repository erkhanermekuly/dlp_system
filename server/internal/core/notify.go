package core

import (
	"crypto/tls"
	"fmt"
	"log/slog"
	"mime"
	"net"
	"net/smtp"
	"os"
	"strconv"
	"strings"
	"sync"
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
}

func mailConfiguration() mailConfig {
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
	return M{"enabled": config.enabled(), "minimum_severity": config.minimum, "recipients": len(config.recipients), "starttls": config.startTLS,
		"queued": len(mail.queue), "sent": mail.sent, "failed": mail.failed, "dropped": mail.dropped, "last_error": mail.lastError, "last_sent_at": mail.lastSentAt}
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
		"\r\nDate: " + time.Now().Format(time.RFC1123Z) +
		"\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=\"utf-8\"\r\nContent-Transfer-Encoding: 8bit\r\n\r\n"
	return []byte(header + strings.Join(lines, "\r\n") + "\r\n")
}

func deliver(config mailConfig, message []byte) error {
	address := net.JoinHostPort(config.host, strconv.Itoa(config.port))
	connection, err := net.DialTimeout("tcp", address, 15*time.Second)
	if err != nil {
		return err
	}
	_ = connection.SetDeadline(time.Now().Add(30 * time.Second))
	client, err := smtp.NewClient(connection, config.host)
	if err != nil {
		connection.Close()
		return err
	}
	defer client.Close()
	if config.startTLS {
		if err := client.StartTLS(&tls.Config{ServerName: config.host, MinVersion: tls.VersionTLS12}); err != nil {
			return err
		}
	}
	if config.username != "" {
		if err := client.Auth(smtp.PlainAuth("", config.username, config.password, config.host)); err != nil {
			return err
		}
	}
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
		if !config.enabled() {
			mail.Lock()
			mail.pending--
			mail.Unlock()
			continue
		}
		err := deliver(config, compose(config, incident))
		mail.Lock()
		mail.pending--
		if err != nil {
			// The mail server is external: record the failure, keep serving. The address and the text stay out of the log.
			mail.failed++
			mail.lastError = fmt.Sprintf("%T", err)
			slog.Warn("incident e-mail was not delivered", "kind", mail.lastError)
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
