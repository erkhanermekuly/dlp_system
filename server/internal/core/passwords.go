package core

import (
	_ "embed"
	"strings"
	"sync"
	"unicode/utf8"
)

// Weak passwords are refused when a password is set (ТЗ 2.1, SC-05; OWASP ASVS 2.1.7). The installation works without
// the internet, so the check is local: the 10 000 most common passwords (SecLists, MIT licence, passwords/LICENSE-SecLists),
// also with digits and signs added before or after, the login of the account inside the password, a password of one
// or two repeated characters or pieces, and runs of the keyboard or the alphabet.

//go:embed passwords/common.txt
var commonPasswordList string

var (
	commonPasswordsOnce sync.Once
	commonPasswords     map[string]bool
)

func isCommonPassword(value string) bool {
	commonPasswordsOnce.Do(func() {
		commonPasswords = map[string]bool{}
		for _, line := range strings.Split(commonPasswordList, "\n") {
			if line = strings.TrimSpace(line); line != "" {
				commonPasswords[line] = true
			}
		}
	})
	return commonPasswords[value]
}

// sequences are runs a person types without thinking: digits, the alphabet and the rows of the keyboard, also backwards.
var sequences = func() []string {
	runs := []string{"01234567890123456789", "abcdefghijklmnopqrstuvwxyz", "qwertyuiopasdfghjklzxcvbnm", "1qaz2wsx3edc4rfv5tgb6yhn",
		"йцукенгшщзхъфывапролджэячсмитьбю", "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"}
	out := append([]string{}, runs...)
	for _, run := range runs {
		letters := []rune(run)
		for i, j := 0, len(letters)-1; i < j; i, j = i+1, j-1 {
			letters[i], letters[j] = letters[j], letters[i]
		}
		out = append(out, string(letters))
	}
	return out
}()

// WeakPassword tells why a password must not be used, or "" when it may. login is the account it is for.
func WeakPassword(password, login string) string {
	lower := strings.ToLower(strings.TrimSpace(password))
	if lower == "" {
		return ""
	}
	if isCommonPassword(lower) {
		return "Это один из самых распространённых паролей: придумайте другой"
	}
	// A common word with digits and signs around it: «Password2026!», «2026dragon».
	base := strings.Trim(lower, "0123456789!@#$%^&*()_+-=.,;:?~`'\"[]{}<>/\\| ")
	if utf8.RuneCountInString(base) >= 3 && isCommonPassword(base) {
		return "Пароль — распространённое слово с цифрами или знаками: придумайте другой"
	}
	if name := strings.ToLower(strings.TrimSpace(login)); utf8.RuneCountInString(name) >= 4 && strings.Contains(lower, name) {
		return "Пароль не должен содержать имя учётной записи"
	}
	distinct := map[rune]bool{}
	for _, letter := range lower {
		distinct[letter] = true
	}
	if len(distinct) <= 3 {
		return "В пароле слишком мало разных знаков"
	}
	for _, run := range sequences {
		if strings.Contains(run+run, lower) {
			return "Пароль — подряд идущие клавиши, буквы или цифры: придумайте другой"
		}
	}
	return ""
}

// Password adds the reason a password is weak to a check, under the field name.
func (v *Check) Password(field, password, login string) {
	if reason := WeakPassword(password, login); reason != "" {
		v.That(false, field, reason)
	}
}
