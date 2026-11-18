package core

import "strings"

// Checks of a policy before it is published (ТЗ, PL-05): its fields are filled in and its condition is valid (also
// enforced when it is saved), it does not repeat an active rule, and it does not conflict with one — the same data
// in an overlapping scope handled in another way.

// PolicyFinding is one result of the check.
type PolicyFinding struct {
	Kind     string `json:"kind"` // missing | invalid | duplicate | conflict | overlap
	Field    string `json:"field,omitempty"`
	PolicyID string `json:"policy_id,omitempty"`
	Policy   string `json:"policy,omitempty"`
	Message  string `json:"message"`
}

// valued are the conditions that are nothing without a value.
var valued = map[string]string{"keyword": "ключевые слова", "regex": "выражение", "extension": "расширения", "classifier": "классификатор",
	"fingerprint": "эталон", "edm": "выгрузку", "application": "программы"}

// scopesMeet tells whether some computer can be in the scope of both rules.
func scopesMeet(a, b *PolicyConfig) bool {
	if a.Department != "" && b.Department != "" && a.Department != b.Department {
		return false
	}
	if len(a.EndpointIDs) > 0 && len(b.EndpointIDs) > 0 {
		shared := false
		for _, x := range a.EndpointIDs {
			for _, y := range b.EndpointIDs {
				shared = shared || x == y
			}
		}
		if !shared {
			return false
		}
	}
	return true // groups may share members, so different groups still meet
}

// detectsSame tells whether two conditions can match the same action.
func detectsSame(a, b *PolicyConfig) bool {
	if a.Channel != b.Channel {
		return false
	}
	if a.Channel == "file" && a.Location != b.Location && a.Location != "any" && b.Location != "any" &&
		!(a.Location == "removable" || b.Location == "removable") {
		return false
	}
	if len(a.Sites) > 0 && len(b.Sites) > 0 {
		shared := false
		bDomains := SiteDomains(b.Sites)
		for _, domain := range SiteDomains(a.Sites) {
			shared = shared || OnSite(domain, bDomains)
		}
		if !shared {
			return false
		}
	}
	if a.Condition == "any" || b.Condition == "any" {
		return true
	}
	if a.Condition != b.Condition {
		return false
	}
	return strings.EqualFold(strings.TrimSpace(a.Value), strings.TrimSpace(b.Value))
}

var modeLabel = map[string]string{"audit": "только регистрирует", "alert": "предупреждает", "block": "блокирует", "approval": "требует согласования"}

var usbLabel = map[string]string{"observe": "только наблюдает", "deny_write": "запрещает запись", "deny_all": "запрещает съёмные диски"}

// CheckPolicy checks a configuration against the active policies (others: published, enabled; self is skipped).
func CheckPolicy(config *PolicyConfig, selfID string, others []ActivePolicy) []PolicyFinding {
	findings := []PolicyFinding{}
	if strings.TrimSpace(config.Name) == "" {
		findings = append(findings, PolicyFinding{Kind: "missing", Field: "name", Message: "Не задано название"})
	}
	if what, needs := valued[config.Condition]; needs && strings.TrimSpace(config.Value) == "" {
		findings = append(findings, PolicyFinding{Kind: "missing", Field: "value", Message: "Для этого условия укажите " + what})
	}
	if problem := ValueProblem(config); problem != "" {
		findings = append(findings, PolicyFinding{Kind: "invalid", Field: "value", Message: problem})
	}
	for i := range others {
		other := &others[i]
		if other.ID == selfID {
			continue
		}
		switch {
		case config.SameRule(&other.Config):
			findings = append(findings, PolicyFinding{Kind: "duplicate", PolicyID: other.ID, Policy: other.Name,
				Message: "Повторяет действующую политику: то же условие в той же области"})
		case !scopesMeet(config, &other.Config) || !detectsSame(config, &other.Config):
		case config.Channel == "usb" && config.USBAction != other.Config.USBAction && (config.USBAction != "observe" || other.Config.USBAction != "observe"):
			findings = append(findings, PolicyFinding{Kind: "conflict", PolicyID: other.ID, Policy: other.Name,
				Message: "Для тех же носителей одна политика " + usbLabel[config.USBAction] + ", другая " + usbLabel[other.Config.USBAction] + ": действует более строгая"})
		case config.Mode != other.Config.Mode && (config.Mode == "block" || other.Config.Mode == "block" || config.Mode == "approval" || other.Config.Mode == "approval"):
			findings = append(findings, PolicyFinding{Kind: "conflict", PolicyID: other.ID, Policy: other.Name,
				Message: "Те же данные в пересекающейся области: эта политика " + modeLabel[config.Mode] + ", «" + other.Name + "» " + modeLabel[other.Config.Mode]})
		default:
			findings = append(findings, PolicyFinding{Kind: "overlap", PolicyID: other.ID, Policy: other.Name,
				Message: "Срабатывает на те же данные в пересекающейся области: события будут отмечены обеими политиками"})
		}
	}
	return findings
}

// ValueProblem is what Validate says about a configuration, as a sentence, or "" when it is valid.
func ValueProblem(config *PolicyConfig) string {
	probe := *config
	err := probe.Validate()
	if err == nil {
		return ""
	}
	if failure, ok := err.(*Error); ok {
		switch detail := failure.Detail.(type) {
		case string:
			return detail
		case []M:
			if len(detail) > 0 {
				if message, _ := detail[0]["msg"].(string); message != "" {
					return strings.TrimPrefix(message, "Value error, ")
				}
			}
		}
	}
	return err.Error()
}
