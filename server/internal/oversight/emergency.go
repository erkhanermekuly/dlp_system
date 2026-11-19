package oversight

import (
	"net/http"
	"net/mail"
	"strings"

	"universitydlp/internal/core"
)

// PV-06. The head of information security and the auditor are named in the console; an account is marked
// «аварийная» in the list of users. The marking of the records and the letters are in core (emergency.go).

func securityHead(c *core.Ctx) (any, error) {
	head, err := core.GetSecurityHead(c.Tx)
	if err != nil {
		return nil, err
	}
	accounts, err := core.Column[string](c.Tx, "SELECT username FROM users WHERE emergency=? ORDER BY username", true)
	if err != nil {
		return nil, err
	}
	return core.M{"name": head.Name, "email": head.Email, "auditor_email": head.AuditorEmail, "emergency_accounts": accounts,
		"mail": core.MailStatus()}, nil
}

func addresses(field, value string) (string, error) {
	var clean []string
	for _, part := range strings.Split(value, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if parsed, err := mail.ParseAddress(part); err != nil || parsed.Address != part {
			return "", core.Invalid(field, "Укажите адреса почты через запятую, например ib@kaztbu.edu.kz")
		}
		clean = append(clean, part)
	}
	if len(clean) > 10 {
		return "", core.Invalid(field, "Не более 10 адресов")
	}
	return strings.Join(clean, ", "), nil
}

func saveSecurityHead(c *core.Ctx) (any, error) {
	var body struct {
		Name         string `json:"name"`
		Email        string `json:"email"`
		AuditorEmail string `json:"auditor_email"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("name", strings.TrimSpace(body.Name), 0, 200)
	if err := v.Err(); err != nil {
		return nil, err
	}
	email, err := addresses("email", body.Email)
	if err != nil {
		return nil, err
	}
	auditor, err := addresses("auditor_email", body.AuditorEmail)
	if err != nil {
		return nil, err
	}
	head := core.SecurityHead{Name: strings.TrimSpace(body.Name), Email: email, AuditorEmail: auditor}
	if err := core.PutSetting(c.Tx, core.SecurityHeadSetting, head); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "oversight.security_head_changed", "", core.M{"name": head.Name, "email": head.Email, "auditor_email": head.AuditorEmail}); err != nil {
		return nil, err
	}
	return securityHead(c)
}

func setEmergency(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	var body struct {
		Emergency *bool  `json:"emergency"`
		Reason    string `json:"reason"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	if body.Emergency == nil {
		return nil, core.Invalid("emergency", "Укажите, аварийная ли это учётная запись")
	}
	var v core.Check
	v.Len("reason", strings.TrimSpace(body.Reason), 3, 500)
	if err := v.Err(); err != nil {
		return nil, err
	}
	user, err := core.Get[core.User](c.Tx, "SELECT * FROM users WHERE id=?"+c.Tx.ForUpdate(), c.Param("user_id"))
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, core.NotFound()
	}
	if *body.Emergency && (user.FromDirectory() || user.FromSSO()) {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Аварийной может быть только локальная учётная запись: она нужна, когда вход через каталог или Keycloak недоступен")
	}
	if user.Emergency != *body.Emergency {
		if _, err := c.Tx.Exec("UPDATE users SET emergency=? WHERE id=?", *body.Emergency, user.ID); err != nil {
			return nil, err
		}
		// Written after the change: marking an account is itself told to the head of information security.
		if err := c.Audit(c.User.Username, "user.emergency_changed", user.Username, core.M{"emergency": *body.Emergency, "reason": strings.TrimSpace(body.Reason)}); err != nil {
			return nil, err
		}
		if *body.Emergency {
			if err := core.SignedAudit(c.Tx, user.Username, "user.emergency_assigned", user.Username, core.M{"by": c.User.Username, "reason": strings.TrimSpace(body.Reason)}); err != nil {
				return nil, err
			}
		}
	}
	return core.M{"id": user.ID, "username": user.Username, "emergency": *body.Emergency}, nil
}
