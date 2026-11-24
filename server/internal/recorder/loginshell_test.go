package recorder

import (
	"bytes"
	"strings"
	"testing"
)

func TestLoginShellTableAndCall(t *testing.T) {
	if !IsLoginShellName("-dlp-shell") || !IsLoginShellName("/usr/local/bin/dlp-shell") || IsLoginShellName("dlp-session-recorder") {
		t.Fatal("name")
	}
	table := ParseShells("# comment\n* /bin/bash\na.ivanov /usr/bin/zsh  # his own\nbroken\nroot /usr/local/bin/dlp-shell\n")
	all := func(string) bool { return true }
	if got := RealShell(table, "a.ivanov", all); got != "/usr/bin/zsh" {
		t.Fatal(got)
	}
	if got := RealShell(table, "b.petrov", all); got != "/bin/bash" {
		t.Fatal(got)
	}
	// The recorder is never its own real shell; a shell that is not there is passed over.
	if got := RealShell(table, "root", all); got != "/bin/bash" {
		t.Fatal(got)
	}
	if got := RealShell(table, "a.ivanov", func(p string) bool { return p == "/bin/sh" }); got != "/bin/sh" {
		t.Fatal(got)
	}
	again := ParseShells(table.Format())
	if again["a.ivanov"] != "/usr/bin/zsh" || again["*"] != "/bin/bash" || !strings.HasPrefix(table.Format(), "#") {
		t.Fatalf("%v", again)
	}

	call := ParseLoginShellCall([]string{"-dlp-shell"})
	if !call.Login || call.Command != "" || len(call.Args) != 0 {
		t.Fatalf("%+v", call)
	}
	call = ParseLoginShellCall([]string{"dlp-shell", "-c", "uptime; df -h"})
	if call.Login || call.Command != "uptime; df -h" || len(call.Args) != 2 {
		t.Fatalf("%+v", call)
	}

	o, ok, err := ForcedWrapper("/usr/local/bin/dlp-session-recorder shell --fail-closed --sftp-server /usr/libexec/openssh/sftp-server")
	if !ok || err != nil || !o.FailClosed || o.SFTPServer != "/usr/libexec/openssh/sftp-server" {
		t.Fatalf("%+v %v %v", o, ok, err)
	}
	if _, ok, _ := ForcedWrapper("/usr/local/bin/dlp-session-recorder shell; bash"); ok {
		t.Fatal("a command that merely starts like the wrapper")
	}
	if _, ok, _ := ForcedWrapper("internal-sftp"); ok {
		t.Fatal("internal-sftp")
	}
	if _, ok, err := ForcedWrapper("dlp-session-recorder shell --record-keys"); !ok || err == nil {
		t.Fatal("unknown option")
	}
}

func TestLoginAccountsAndShells(t *testing.T) {
	passwd := strings.Join([]string{
		"root:x:0:0:root:/root:/bin/bash",
		"daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin",
		"sshd:x:105:65534::/run/sshd:/usr/sbin/nologin",
		"a.ivanov:x:1000:1000::/home/a.ivanov:/usr/bin/zsh",
		"backup:x:1001:1001::/home/backup:/bin/false",
		"nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin",
		"svc:x:999:999::/srv:/bin/bash",
	}, "\n")
	if got := strings.Join(LoginAccounts(passwd, 1000), ","); got != "root,a.ivanov" {
		t.Fatal(got)
	}
	if MinUID("UID_MIN 500\n") != 500 || MinUID("") != 1000 {
		t.Fatal("UID_MIN")
	}
	text, changed := WithShell("/bin/sh\n/bin/bash", LoginShellPath)
	if !changed || text != "/bin/sh\n/bin/bash\n"+LoginShellPath+"\n" {
		t.Fatalf("%q", text)
	}
	if _, changed := WithShell(text, LoginShellPath); changed {
		t.Fatal("added twice")
	}
}

func TestPAMHelpers(t *testing.T) {
	if CgroupOf("0::/user.slice/user-1000.slice/session-7.scope\n") != "/user.slice/user-1000.slice/session-7.scope" {
		t.Fatal("v2")
	}
	if CgroupOf("12:pids:/x\n1:name=systemd:/user.slice/user-0.slice/session-3.scope\n") != "/user.slice/user-0.slice/session-3.scope" {
		t.Fatal("v1")
	}
	for cgroup, want := range map[string]bool{
		"/user.slice/user-1000.slice/session-7.scope": true,
		"/system.slice/ssh.service":                   false, // every connection is there without pam_systemd
		"/user.slice/../session-1.scope":              false,
		"session-1.scope":                             false,
	} {
		if SessionScope(cgroup) != want {
			t.Errorf("%s", cgroup)
		}
	}
	if !ProcsListed("12\n345\n", 345) || ProcsListed("12\n3456\n", 345) {
		t.Fatal("procs")
	}
	config := "port 22\nforcecommand internal-sftp -d /upload\nsubsystem sftp internal-sftp\n"
	if EffectiveForceCommand(config) != "internal-sftp -d /upload" || EffectiveForceCommand("forcecommand none\n") != "" {
		t.Fatal("forcecommand")
	}
	if !OwnCommand("internal-sftp") || OwnCommand("/usr/local/bin/dlp-session-recorder shell --fail-closed") || OwnCommand("") {
		t.Fatal("own command")
	}
	if !AccountShellBlocked("/usr/sbin/nologin") || !AccountShellBlocked("/bin/false") || AccountShellBlocked("/usr/local/bin/dlp-shell") {
		t.Fatal("blocked")
	}
	if limitText(strings.Repeat("я", 10), 5) != "яя" {
		t.Fatal(limitText(strings.Repeat("я", 10), 5))
	}
}

func TestPlainOutputHelpers(t *testing.T) {
	if IsBinary([]byte("Привет, мир\n")) || IsBinary([]byte("cut \xd0")) {
		t.Fatal("text taken for data")
	}
	if !IsBinary([]byte("PK\x03\x04\x00\x00")) || !IsBinary(bytes.Repeat([]byte{0xff, 0xfe, 0x80}, 20)) {
		t.Fatal("data taken for text")
	}
	if string(CRLF([]byte("a\nb\r\nc\n"))) != "a\r\nb\r\nc\r\n" {
		t.Fatalf("%q", CRLF([]byte("a\nb\r\nc\n")))
	}
}
