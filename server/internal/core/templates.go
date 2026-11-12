package core

import (
	"encoding/json"
	"errors"
	"slices"
)

// Ready-made policies. A new installation protects from the first minute: the server brings a small set of policies
// that an administrator would otherwise have to compose by hand, publish and confirm. They are ordinary policies
// afterwards: each can be edited, paused or archived, and a policy the administrator removed is not brought back.

// PolicyTemplate is one ready-made policy.
type PolicyTemplate struct {
	Key    string       `json:"key"`
	Why    string       `json:"why"` // what it protects against, in one line for the administrator
	Config PolicyConfig `json:"policy"`
}

const templatesKey = "policy_templates" // key of the template → id of the policy made from it (or covering it)

func template(key, name, why string, change func(*PolicyConfig)) PolicyTemplate {
	config := DefaultPolicy()
	config.Name, config.Description = name, why
	config.Channel, config.Condition, config.Mode, config.Severity = "file", "classifier", "block", "high"
	config.Location, config.InspectContent, config.CreateIncident, config.NotifyUser = "untrusted_removable", true, true, true
	change(&config)
	return PolicyTemplate{Key: key, Why: why, Config: config}
}

// browser makes a ready-made policy that refuses files with a classifier on their way to a site.
func browser(key, name, classifier, why string) PolicyTemplate {
	return template(key, name, why, func(p *PolicyConfig) { p.Channel, p.Location, p.Value = "web", "any", classifier })
}

// PolicyTemplates lists the ready-made policies. The classifiers are the ones the Windows agent recognises itself.
func PolicyTemplates() []PolicyTemplate {
	return []PolicyTemplate{
		template("removable_iin_block", "ИИН на съёмном носителе: блокировка",
			"Файл с ИИН, записанный на недоверенный съёмный носитель, убирается с носителя в карантин на компьютере.",
			func(p *PolicyConfig) { p.Value = "kz_iin" }),
		template("removable_iban_block", "Банковские счета на съёмном носителе: блокировка",
			"Файл с банковским счётом KZ IBAN, записанный на недоверенный съёмный носитель, убирается в карантин.",
			func(p *PolicyConfig) { p.Value = "iban_kz" }),
		template("removable_card_block", "Номера платёжных карт на съёмном носителе: блокировка",
			"Файл с номером платёжной карты, записанный на недоверенный съёмный носитель, убирается в карантин.",
			func(p *PolicyConfig) { p.Value = "payment_card" }),
		template("removable_credentials_block", "Пароли и ключи на съёмном носителе: блокировка",
			"Файл с паролями, ключами API или приватными ключами, записанный на недоверенный съёмный носитель, убирается в карантин.",
			func(p *PolicyConfig) { p.Value = "credentials" }),
		template("removable_eds_key_block", "Ключи ЭЦП на съёмном носителе: блокировка",
			"Ключ ЭЦП (.p12, .pfx НУЦ РК), хранилище ключей или закрытый ключ, записанный на недоверенный съёмный носитель, убирается в карантин. Файл узнаётся по содержимому, переименование не помогает.",
			func(p *PolicyConfig) { p.Value = EDSKeyClassifier }),
		template("removable_confidential_block", "Документы с грифом на съёмном носителе: блокировка",
			"Файл с грифом конфиденциальности («Конфиденциально», «Для служебного пользования», «Құпия»), записанный на недоверенный съёмный носитель, убирается в карантин.",
			func(p *PolicyConfig) { p.Value = "confidential_marker" }),
		template("removable_student_records_alert", "Учебные ведомости на съёмном носителе: предупреждение",
			"Ведомости и списки студентов на съёмном носителе: инцидент для проверки, без блокировки.",
			func(p *PolicyConfig) {
				p.Value, p.Mode, p.Location, p.Severity, p.NotifyUser = "student_records", "alert", "removable", "medium", false
			}),
		template("removable_write_audit", "Запись на съёмный носитель: учёт",
			"Каждый файл, записанный на съёмный носитель, попадает в журнал событий: кто, что, на какой носитель.",
			func(p *PolicyConfig) {
				p.Condition, p.Value, p.Mode, p.Location, p.Severity = "any", "", "audit", "removable", "low"
				p.InspectContent, p.CreateIncident, p.NotifyUser = false, false, false
			}),
		browser("web_iin_block", "ИИН при отправке через браузер: блокировка", "kz_iin",
			"Файл с ИИН не уходит на сайт: веб-мессенджер, почту, облачный диск. Его останавливает расширение браузера."),
		browser("web_iban_block", "Банковские счета при отправке через браузер: блокировка", "iban_kz",
			"Файл с банковским счётом KZ IBAN не уходит на сайт."),
		browser("web_card_block", "Номера платёжных карт при отправке через браузер: блокировка", "payment_card",
			"Файл с номером платёжной карты не уходит на сайт."),
		browser("web_credentials_block", "Пароли и ключи при отправке через браузер: блокировка", "credentials",
			"Файл с паролями, ключами API или приватными ключами не уходит на сайт."),
		browser("web_eds_key_block", "Ключи ЭЦП при отправке через браузер: блокировка", EDSKeyClassifier,
			"Ключ ЭЦП (.p12, .pfx НУЦ РК), хранилище ключей или закрытый ключ не уходит на сайт, как бы файл ни назывался."),
		browser("web_confidential_block", "Документы с грифом при отправке через браузер: блокировка", "confidential_marker",
			"Файл с грифом конфиденциальности не уходит на сайт."),
		template("web_upload_audit", "Отправка файлов через браузер: учёт",
			"Каждый файл, отправленный на сайт через браузер, попадает в журнал событий: кто, какой файл, на какой сайт.",
			func(p *PolicyConfig) {
				p.Channel, p.Condition, p.Value, p.Mode, p.Location, p.Severity = "web", "any", "", "audit", "any", "low"
				p.InspectContent, p.CreateIncident, p.NotifyUser = false, false, false
			}),
		template("usb_untrusted_alert", "Недоверенный USB-носитель: предупреждение",
			"Подключение съёмного носителя, которого нет в списке доверенных, отмечается в журнале.",
			func(p *PolicyConfig) {
				p.Channel, p.Condition, p.Value, p.Mode, p.Location, p.Severity = "usb", "untrusted", "", "alert", "any", "medium"
				p.InspectContent, p.CreateIncident, p.NotifyUser = false, false, false
			}),
	}
}

// TemplateState says what became of a ready-made policy on this installation.
type TemplateState struct {
	PolicyTemplate
	PolicyID string `json:"policy_id"` // "" when it was never applied
	State    string `json:"state"`     // absent | active | draft | paused | archived | removed
}

func appliedTemplates(t *Tx) (map[string]string, error) {
	applied := map[string]string{}
	raw, found, err := GetSetting(t, templatesKey)
	if err != nil || !found {
		return applied, err
	}
	return applied, json.Unmarshal(raw, &applied)
}

// PolicyTemplateStates lists the ready-made policies with their state here.
func PolicyTemplateStates(t *Tx) ([]TemplateState, error) {
	applied, err := appliedTemplates(t)
	if err != nil {
		return nil, err
	}
	out := []TemplateState{}
	for _, item := range PolicyTemplates() {
		state := TemplateState{PolicyTemplate: item, PolicyID: applied[item.Key], State: "absent"}
		if state.PolicyID != "" {
			policy, err := Get[Policy](t, "SELECT * FROM policies WHERE id=?", state.PolicyID)
			if err != nil {
				return nil, err
			}
			state.State = "removed"
			if policy != nil {
				state.State = policy.Status
			}
		}
		out = append(out, state)
	}
	return out, nil
}

// ApplyPolicyTemplates creates, confirms and publishes the ready-made policies that were never applied here (all of
// them, or the given keys). A template whose rule an active policy already carries is counted as covered by it.
// It returns the names of the policies it published.
func ApplyPolicyTemplates(t *Tx, actor string, keys []string) ([]string, error) {
	applied, err := appliedTemplates(t)
	if err != nil {
		return nil, err
	}
	active, err := ActivePolicies(t, true)
	if err != nil {
		return nil, err
	}
	published := []string{}
	changed := false
	for _, item := range PolicyTemplates() {
		if applied[item.Key] != "" || (len(keys) > 0 && !slices.Contains(keys, item.Key)) {
			continue
		}
		config := item.Config
		if err := config.Validate(); err != nil {
			return nil, errors.New("ready-made policy " + item.Key + " is not valid")
		}
		covered := ""
		for i := range active {
			if config.SameRule(&active[i].Config) {
				covered = active[i].ID
			}
		}
		changed = true
		if covered != "" {
			applied[item.Key] = covered
			continue
		}
		if reason, err := BlockPublishError(t, &config); err != nil {
			return nil, err
		} else if reason != "" {
			return nil, errors.New("ready-made policy " + item.Key + " cannot be published: " + reason)
		}
		policy := Policy{ID: UID(), Name: config.Name, Status: "active", Version: 1, Config: ToJSON(config), UpdatedAt: Now()}
		if err := Insert(t, "policies", &policy); err != nil {
			return nil, err
		}
		if err := Insert(t, "policy_versions", &PolicyVersion{ID: UID(), PolicyID: policy.ID, Version: 1, Config: policy.Config, Author: actor, CreatedAt: Now()}); err != nil {
			return nil, err
		}
		if err := SignedAudit(t, actor, "policy.created", policy.ID, M{"template": item.Key}); err != nil {
			return nil, err
		}
		if config.Mode == "block" || config.Severity == "critical" {
			review := PolicyReview{ID: UID(), PolicyID: policy.ID, Version: 1, Reviewer: actor, Comment: "Готовая политика поставки: условие и область действия заданы разработчиком", ReviewedAt: Now()}
			if err := Insert(t, "policy_reviews", &review); err != nil {
				return nil, err
			}
			if err := SignedAudit(t, actor, "policy.reviewed", policy.ID, M{"version": 1, "comment": review.Comment}); err != nil {
				return nil, err
			}
		}
		if err := Publish(t, &policy, actor); err != nil {
			return nil, err
		}
		if err := SignedAudit(t, actor, "policy.active", policy.ID, M{"template": item.Key}); err != nil {
			return nil, err
		}
		applied[item.Key] = policy.ID
		published = append(published, config.Name)
	}
	if !changed {
		return published, nil
	}
	if err := PutSetting(t, templatesKey, applied); err != nil {
		return nil, err
	}
	return published, SignedAudit(t, actor, "policy.templates_applied", "", M{"published": published})
}
