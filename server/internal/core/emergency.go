package core

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"time"
)

// Emergency accounts (ТЗ, PV-06). An account marked «аварийная» is the local account kept for the day the identity
// provider or the directory does not answer. Whatever it does is told to the head of information security at once:
// every record of the audit log written on its behalf is marked emergency_account, goes to the recipients of the
// stream «alarms» (SIEM, Telegram, webhook) as an alarm of critical severity, and is mailed to the head of
// information security. A request of such an account that changes nothing is recorded too (emergency.request), so a
// session that only reads is not silent; to keep the mailbox readable such requests are mailed at most once in
// ten minutes per account, while every one of them stays in the audit log and on the alarm stream. The recovery of
// an account from the host (dlp-server break-glass) is told the same way.

// SecurityHeadSetting is where the console keeps who the head of information security is.
const SecurityHeadSetting = "security_head"

// SecurityHead is the person emergency notices go to.
type SecurityHead struct {
	Name  string `json:"name"`
	Email string `json:"email"`
	// AuditorEmail receives the quarterly report on privileged roles (PV-05).
	AuditorEmail string `json:"auditor_email"`
}

// GetSecurityHead returns the head of information security; empty when the console was never told.
func GetSecurityHead(t *Tx) (SecurityHead, error) {
	var head SecurityHead
	raw, found, err := GetSetting(t, SecurityHeadSetting)
	if err != nil || !found {
		return head, err
	}
	_ = raw.Decode(&head)
	return head, nil
}

// Recipients of emergency notices: the head of information security, or the recipients of incident warnings
// when no address was given.
func (h SecurityHead) recipients() []string { return splitAddresses(h.Email) }

// AuditorRecipients are the addresses of the auditor, or those of the head of information security.
func (h SecurityHead) AuditorRecipients() []string {
	if auditor := splitAddresses(h.AuditorEmail); len(auditor) > 0 {
		return auditor
	}
	return h.recipients()
}

func splitAddresses(text string) []string {
	var out []string
	for _, address := range strings.Split(text, ",") {
		if address = strings.TrimSpace(address); address != "" {
			out = append(out, address)
		}
	}
	return out
}

// isServiceActor: records written by the server itself, by agents or by sources are never an account's action.
func isServiceActor(actor string) bool {
	if actor == "" || strings.Contains(actor, ":") {
		return true
	}
	for _, service := range ServiceActors {
		if actor == service {
			return true
		}
	}
	return false
}

// emergencyActor tells whether the actor of an audit record is an emergency account.
func emergencyActor(t *Tx, actor string) (bool, error) {
	if isServiceActor(actor) {
		return false, nil
	}
	flags, err := Column[bool](t, "SELECT emergency FROM users WHERE username=?", actor)
	if err != nil || len(flags) == 0 {
		return false, err
	}
	return flags[0], nil
}

var emergencyMail = struct {
	sync.Mutex
	last map[string]time.Time
}{last: map[string]time.Time{}}

// EmergencyNoticeQuiet is how long requests that change nothing stay unmailed after the previous letter.
const EmergencyNoticeQuiet = 10 * time.Minute

var actionLabel = map[string]string{
	"auth.login": "вход в консоль", "auth.logout": "выход", "auth.break_glass": "аварийное восстановление учётной записи с сервера",
	"emergency.request": "обращение к консоли", "auth.login_failed": "неудачная попытка входа",
}

// noticeEmergency prepares the letter about a record; it is sent when the transaction commits.
func noticeEmergency(t *Tx, row *Audit) error {
	head, err := GetSecurityHead(t)
	if err != nil {
		return err
	}
	label := actionLabel[row.Action]
	if label == "" {
		label = row.Action
	}
	details := row.Details.Map()
	lines := []string{
		"Аварийная учётная запись: " + row.Actor,
		"Действие: " + label,
	}
	if row.Action == "auth.break_glass" {
		lines[0] = "Восстановленная учётная запись: " + row.Target
		if reason, _ := details["reason"].(string); reason != "" {
			lines = append(lines, "Основание: "+reason)
		}
	} else if row.Target != "" {
		lines = append(lines, "Объект: "+row.Target)
	}
	if method, _ := details["method"].(string); method != "" {
		lines = append(lines, "Запрос: "+method+" "+row.Target)
	}
	if address, _ := details["ip"].(string); address != "" {
		lines = append(lines, "Адрес: "+address)
	}
	lines = append(lines, "Время (UTC): "+row.CreatedAt, "", "Запись журнала аудита: "+row.ID)
	subject := fmt.Sprintf("[DLP] Аварийная учётная запись %s: %s", row.Actor, label)
	if row.Action == "auth.break_glass" {
		subject = "[DLP] Аварийное восстановление учётной записи " + row.Target
	}
	quiet := row.Action == "emergency.request"
	account := row.Actor
	t.OnCommit(func() {
		if quiet {
			emergencyMail.Lock()
			last := emergencyMail.last[account]
			if time.Since(last) < EmergencyNoticeQuiet {
				emergencyMail.Unlock()
				return
			}
			emergencyMail.last[account] = time.Now()
			emergencyMail.Unlock()
		}
		if !MailNotice(head.recipients(), subject, lines) {
			slog.Warn("the head of information security was not mailed about an emergency account: mail is not configured")
		}
	})
	return nil
}

// ResetEmergencyQuiet forgets when emergency letters were sent (tests).
func ResetEmergencyQuiet() {
	emergencyMail.Lock()
	emergencyMail.last = map[string]time.Time{}
	emergencyMail.Unlock()
}
