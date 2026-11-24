package incidentdoc

import (
	"errors"
	"fmt"
	"net/textproto"
	"strings"
	"testing"
)

// The reason of a failed letter names the answer of the mail server by its code, never by its words.
func TestMailProblemNamesTheAnswerOfTheServer(t *testing.T) {
	cases := []struct {
		err      error
		contains string
	}{
		{&textproto.Error{Code: 535, Msg: "5.7.8 Authentication credentials invalid for ib@kaztbu.edu.kz"}, "не принял учётную запись или пароль (ответ сервера: 535 5.7.8)"},
		{&textproto.Error{Code: 534, Msg: "Please log in with your web browser"}, "не принял учётную запись или пароль (ответ сервера: 534)"},
		{errors.New("smtp: server doesn't support AUTH"), "не предлагает вход по паролю"},
		{errors.New("unencrypted connection"), "не передаётся по незашифрованному соединению"},
		{&textproto.Error{Code: 553, Msg: "5.7.1 Sender address not owned by ib@kaztbu.edu.kz"}, "неверный отправитель) (ответ сервера: 553 5.7.1)"},
		{&textproto.Error{Code: 451, Msg: "4.3.0 Temporary failure"}, "не принял письмо (ответ сервера: 451 4.3.0)"},
		{fmt.Errorf("dial tcp 127.0.0.1:1: connectex: No connection could be made"), "не отвечает"},
		{errors.New("tls: failed to verify certificate: x509: certificate signed by unknown authority"), "STARTTLS"},
	}
	for _, c := range cases {
		got := mailProblem(c.err)
		if !strings.Contains(got, c.contains) {
			t.Errorf("mailProblem(%q) = %q, want it to contain %q", c.err, got, c.contains)
		}
		if strings.Contains(got, "@") {
			t.Errorf("mailProblem(%q) = %q repeats an address of the server's answer", c.err, got)
		}
	}
}
