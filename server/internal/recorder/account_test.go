package recorder

import (
	"bytes"
	"io"
	"testing"
)

func TestAccountNameMatchesTheServer(t *testing.T) {
	// The same cases as core.AccountName on the server: one account however it is spelled.
	for in, want := range map[string]string{
		`KAZUTB\A.Ivanov`:     "a.ivanov",
		"a.ivanov@kazutb.kz":  "a.ivanov",
		"A.IVANOV":            "a.ivanov",
		"  root ":             "root",
		"kazutb/a.ivanov":     "a.ivanov",
		"@odd":                "@odd",
		`DOM\user@realm.test`: "user",
		"":                    "",
	} {
		if got := AccountName(in); got != want {
			t.Errorf("AccountName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSessionsCovers(t *testing.T) {
	var none *Sessions
	if none.Covers("root") {
		t.Fatal("no settings recorded a login")
	}
	all := &Sessions{Scope: "all"}
	if !all.Covers("anyone") {
		t.Fatal("scope all did not cover a login")
	}
	privileged := &Sessions{Scope: "privileged", Accounts: []string{"administrator", "a.ivanov"}}
	for name, want := range map[string]bool{"a.ivanov": true, "A.Ivanov": true, `KAZUTB\a.ivanov`: true, "b.petrov": false, "": false} {
		if privileged.Covers(name) != want {
			t.Errorf("privileged covers %q: %v", name, !want)
		}
	}
	if (&Sessions{Scope: "everyone"}).Covers("root") {
		t.Fatal("an unknown scope recorded a login")
	}
	if !privileged.Equal(&Sessions{Scope: "privileged", Accounts: []string{"administrator", "a.ivanov"}}) || privileged.Equal(all) || none.Equal(all) || !none.Equal(nil) {
		t.Fatal("Equal")
	}
}

func TestWireRoundTrip(t *testing.T) {
	var buffer bytes.Buffer
	part := &Part{StartedAt: Stamp(t0), Width: 80, Height: 24, Events: []Event{{0, "o", "<b>"}}}
	if err := WriteMessage(&buffer, &Message{Type: MsgPart, Piece: 7, Part: part}); err != nil {
		t.Fatal(err)
	}
	m, err := ReadMessage(&buffer)
	if err != nil || m.Type != MsgPart || m.Piece != 7 || m.Part.Events[0].Data != "<b>" {
		t.Fatalf("%v %+v", err, m)
	}
	if _, err := ReadMessage(bytes.NewReader([]byte{0xff, 0xff, 0xff, 0xff})); err == nil {
		t.Fatal("a frame of 4 GiB was announced and not refused")
	}
	if _, err := ReadMessage(bytes.NewReader([]byte{0, 0, 0, 9, '{'})); err != io.ErrUnexpectedEOF {
		t.Fatalf("a cut frame: %v", err)
	}
}

func TestClientAddressAndPlan(t *testing.T) {
	env := map[string]string{"SSH_CONNECTION": "10.10.4.27 52144 10.10.20.15 22"}
	if got := ClientAddress(func(k string) string { return env[k] }); got != "10.10.4.27" {
		t.Fatal(got)
	}
	env = map[string]string{"SSH_CLIENT": "fe80::1 52144 22"}
	if got := ClientAddress(func(k string) string { return env[k] }); got != "fe80::1" {
		t.Fatal(got)
	}
	if got := ClientAddress(func(string) string { return "" }); got != "" {
		t.Fatal(got)
	}

	p, _ := PlanCommand("/bin/bash", "", "")
	if p.Path != "/bin/bash" || len(p.Args) != 1 || p.Args[0] != "-bash" {
		t.Fatalf("login shell %+v", p)
	}
	p, _ = PlanCommand("/usr/bin/zsh", "uptime; df -h", "")
	if p.Path != "/usr/bin/zsh" || p.Args[0] != "zsh" || p.Args[1] != "-c" || p.Args[2] != "uptime; df -h" || p.SFTP {
		t.Fatalf("command %+v", p)
	}
	p, _ = PlanCommand("", "", "")
	if p.Path != "/bin/sh" || p.Args[0] != "-sh" {
		t.Fatalf("no shell %+v", p)
	}
	p, err := PlanCommand("/bin/bash", "internal-sftp -l INFO -f AUTHPRIV", "/usr/lib/openssh/sftp-server")
	if err != nil || !p.SFTP || p.Path != "/usr/lib/openssh/sftp-server" || len(p.Args) != 5 || p.Args[2] != "INFO" {
		t.Fatalf("internal-sftp %+v %v", p, err)
	}
	if _, err := PlanCommand("/bin/bash", "internal-sftp", ""); err == nil {
		t.Fatal("internal-sftp without an sftp-server")
	}
	p, _ = PlanCommand("/bin/bash", "/usr/libexec/openssh/sftp-server", "")
	if !p.SFTP || p.Path != "/bin/bash" {
		t.Fatalf("external sftp-server %+v", p)
	}
	found := FindSFTPServer(func(path string) bool { return path == "/usr/libexec/openssh/sftp-server" })
	if found != "/usr/libexec/openssh/sftp-server" || FindSFTPServer(func(string) bool { return false }) != "" {
		t.Fatal(found)
	}
}
