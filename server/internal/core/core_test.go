package core

import (
	"testing"
	"time"
)

// The formats below are shared with release 0.5.0 and with standard tools; each test pins one of them
// to a published vector, so a change that would orphan stored data fails here first.

func TestFernetSpecificationVector(t *testing.T) {
	key := []byte("cw_0x689RpI-jtRR7oE8h_eQsKImvJapLeSbXpwF4e4=")
	token := []byte("gAAAAAAdwJ6wAAECAwQFBgcICQoLDA0ODy021cpGVWKZ_eEwCGM4BLLF_5CV9dOPmrhuVUPgJobwOz7JcbmrR64jVmpU4IwqDA==")
	plain, err := Decrypt(key, token)
	if err != nil || string(plain) != "hello" {
		t.Fatalf("Decrypt = %q, %v; want hello", plain, err)
	}
	sealed, err := Encrypt(key, []byte("секрет"))
	if err != nil {
		t.Fatal(err)
	}
	if back, err := Decrypt(key, sealed); err != nil || string(back) != "секрет" {
		t.Fatalf("round trip = %q, %v", back, err)
	}
	sealed[len(sealed)-3] ^= 1
	if _, err := Decrypt(key, sealed); err == nil {
		t.Fatal("a changed token was accepted")
	}
}

func TestTOTPRFC6238Vector(t *testing.T) {
	// RFC 6238, appendix B, SHA-1: at T=59 the 8-digit code is 94287082; six digits are its tail.
	code, err := TOTP("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0))
	if err != nil || code != "287082" {
		t.Fatalf("TOTP = %q, %v; want 287082", code, err)
	}
}

func TestPasswordHash(t *testing.T) {
	hash := HashPassword("Correct-Horse-Battery-1")
	if !VerifyPassword("Correct-Horse-Battery-1", hash) || VerifyPassword("correct-horse-battery-1", hash) {
		t.Fatal("password verification is wrong")
	}
	if VerifyPassword("x", "$argon2id$v=19$m=999999999,t=3,p=4$c2FsdA$aGFzaA") {
		t.Fatal("a hash asking for absurd memory was computed")
	}
}

func TestCanonicalJSON(t *testing.T) {
	got := string(Canonical(M{"b": 1, "a": "я \"x\"\n", "c": []any{true, nil, 1.5}, "d": M{"z": 0, "y": "</a>"}}))
	want := `{"a":"я \"x\"\n","b":1,"c":[true,null,1.5],"d":{"y":"</a>","z":0}}`
	if got != want {
		t.Fatalf("Canonical =\n%s\nwant\n%s", got, want)
	}
	// Numbers keep the form they were stored in: a seal computed over 1.0 must not be checked against 1.
	if got := string(Canonical(M{"n": JSON("1.0")})); got != `{"n":1.0}` {
		t.Fatalf("Canonical kept %s", got)
	}
}

func TestKazakhstanIdentifiers(t *testing.T) {
	// Twelve digits with a correct control digit, built here rather than taken from a person.
	digits := []int{9, 0, 0, 1, 0, 1, 3, 0, 0, 1, 2}
	sum := 0
	for i, d := range digits {
		sum += d * (i + 1)
	}
	if sum%11 == 10 {
		t.Skip("the sample needs the second weight row")
	}
	iin := ""
	for _, d := range append(digits, sum%11) {
		iin += string(rune('0' + d))
	}
	if !ValidIIN(iin) || ValidIIN("000000000000") || ValidIIN(iin[:11]+string(rune('0'+(sum%11+1)%10))) {
		t.Fatalf("ValidIIN is wrong for %s", iin)
	}
	if ValidIBAN("KZ00000000000000000000") {
		t.Fatal("an IBAN with a wrong check number was accepted")
	}
	found := Classify("ИИН " + iin + ", пароль: hunter2secret")
	seen := map[string]bool{}
	for _, item := range found {
		seen[item["id"].(string)] = true
	}
	if !seen["kz_iin"] || !seen["credentials"] {
		t.Fatalf("Classify = %v", found)
	}
}

func TestRuleEvaluation(t *testing.T) {
	policy := DefaultPolicy()
	policy.Name, policy.Channel, policy.Condition, policy.Value, policy.Exceptions = "rule", "file", "regex", `договор\s+№\d+`, []string{"public"}
	if err := policy.Validate(); err != nil {
		t.Fatal(err)
	}
	hit := Evaluate(&policy, "file.created", M{"path": `C:\docs\Договор №17.docx`}, false)
	miss := Evaluate(&policy, "file.created", M{"path": `C:\public\Договор №17.docx`}, false)
	other := Evaluate(&policy, "usb.device_connected", M{"path": `Договор №17`}, false)
	if hit["matched"] != true || miss["matched"] != false || other["matched"] != false {
		t.Fatalf("matched: %v %v %v", hit["matched"], miss["matched"], other["matched"])
	}
	policy.Value = `(?<=x)y` // look-behind is not RE2
	if policy.Validate() == nil {
		t.Fatal("an expression the engine cannot run was accepted")
	}
}

func TestCompareVersions(t *testing.T) {
	if CompareVersions("0.2.9", "0.3.0") >= 0 || CompareVersions("0.10.0", "0.9.9") <= 0 || CompareVersions("1.0", "1.0") != 0 {
		t.Fatal("version order is wrong")
	}
}
