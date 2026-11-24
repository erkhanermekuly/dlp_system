package core

import (
	"errors"
	"net/textproto"
	"regexp"
	"strconv"
	"strings"
)

// MailProblem tells the administrator what went wrong without the text of the mail server (it may echo addresses):
// only the code of its answer and the enhanced status («535 5.7.8»), which name the reason exactly.
func MailProblem(err error) string {
	text := strings.ToLower(err.Error())
	code := smtpCode(err)
	answered := func(problem string) string {
		if code == "" {
			return problem
		}
		return problem + " (ответ сервера: " + code + ")"
	}
	switch {
	case strings.Contains(text, "not configured"):
		return "Почтовый сервер не задан"
	case code == "" && (strings.Contains(text, "connection refused") || strings.Contains(text, "no such host") || strings.Contains(text, "i/o timeout") ||
		strings.Contains(text, "connectex") || strings.Contains(text, "dial")):
		return "Почтовый сервер не отвечает: проверьте адрес, порт и доступность из сети сервера DLP"
	case strings.Contains(text, "doesn't support auth"):
		return "Почтовый сервер не предлагает вход по паролю на этом порту: попробуйте порт 465 (SSL) или узнайте у администратора почты, через какой порт программы отправляют письма"
	case strings.Contains(text, "unencrypted connection"):
		return "Пароль не передаётся по незашифрованному соединению: включите STARTTLS или используйте порт 465"
	// Before the words about authentication: «certificate signed by unknown authority» is about TLS, not a password.
	case code == "" && (strings.Contains(text, "tls") || strings.Contains(text, "certificate") || strings.Contains(text, "x509")):
		return "Не удалось установить защищённое соединение (STARTTLS): проверьте сертификат сервера или отключите STARTTLS для внутреннего сервера"
	case strings.HasPrefix(code, "535") || strings.HasPrefix(code, "534") || (code == "" && strings.Contains(text, "auth")):
		return answered("Почтовый сервер не принял учётную запись или пароль")
	case strings.HasPrefix(code, "550") || strings.HasPrefix(code, "553") || strings.HasPrefix(code, "554") || strings.Contains(text, "relay"):
		return answered("Почтовый сервер отказался принять письмо для этого адреса (запрет пересылки или неверный отправитель)")
	case code != "":
		return answered("Почтовый сервер не принял письмо")
	}
	return "Письмо не отправлено: " + Truncate(err.Error(), 200)
}

var enhancedStatus = regexp.MustCompile(`^[245]\.\d{1,3}\.\d{1,3}$`)

// smtpCode is the code of the mail server's answer with its enhanced status, without the words that follow.
func smtpCode(err error) string {
	var reply *textproto.Error
	if !errors.As(err, &reply) {
		return ""
	}
	code := strconv.Itoa(reply.Code)
	if words := strings.Fields(reply.Msg); len(words) > 0 && enhancedStatus.MatchString(words[0]) {
		code += " " + words[0]
	}
	return code
}
