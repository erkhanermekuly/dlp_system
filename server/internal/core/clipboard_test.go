package core

import (
	"reflect"
	"testing"
)

func TestClipboardReportKeepsOnlyStructuredMetadata(t *testing.T) {
	const text = "900515300018"
	policyID := UID()
	got := clipboardEventDetails(M{
		"text": text, "filename": text, "custom": []any{text}, "outcome": text,
		"enforcement_status": "blocked", "enforcement_mechanism": ClipboardMechanism, "inspection_status": "inspected",
		"classifications":    []any{M{"id": "kz_iin", "count": float64(1), "value": text}, M{"id": text, "count": float64(1)}},
		"local_rule_matches": []any{M{"policy_id": policyID, "version": float64(2), "value": text}, M{"policy_id": text, "version": float64(2)}},
	})
	want := M{
		"enforcement_status": "blocked", "enforcement_mechanism": ClipboardMechanism, "inspection_status": "inspected",
		"classifications":    []any{M{"id": "kz_iin", "count": float64(1)}},
		"local_rule_matches": []any{M{"policy_id": policyID, "version": float64(2)}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("clipboard metadata = %#v, want %#v", got, want)
	}
}

func TestClipboardPolicyEvaluatesTextAndRequiresCapableAgent(t *testing.T) {
	policy := DefaultPolicy()
	policy.Name, policy.Channel, policy.Mode = "ИИН в буфере обмена", "clipboard", "block"
	policy.Condition, policy.Value, policy.InspectContent = "classifier", "kz_iin", true
	if err := policy.Validate(); err != nil {
		t.Fatal(err)
	}
	if reason, err := BlockPublishError(nil, &policy); err != nil || reason != "" {
		t.Fatalf("publishing clipboard policy: %q %v", reason, err)
	}
	for _, event := range []string{ClipboardCopyEvent, "clipboard.unknown", "web.upload"} {
		result := Evaluate(&policy, event, M{"text": "ИИН 900515300018"}, false)
		if result["matched"] != (event == ClipboardCopyEvent) {
			t.Errorf("%s, result = %#v", event, result)
		}
	}
	active := &ActivePolicy{Config: policy, Version: 2}
	receipt := M{"status": "clipboard", "version": float64(2)}
	endpoint := &Endpoint{AgentVersion: "0.9.11", Capabilities: ToJSON([]string{ClipboardCapability})}
	if state := PolicyDeliveryState(active, receipt, endpoint, true); state != "clipboard_capability_unreported" {
		t.Errorf("old agent receipt = %s", state)
	}
	endpoint.AgentVersion = "0.9.12"
	if state := PolicyDeliveryState(active, receipt, endpoint, true); state != "clipboard" {
		t.Errorf("capable agent receipt = %s", state)
	}
}
