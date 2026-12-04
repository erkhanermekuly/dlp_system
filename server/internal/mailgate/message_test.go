package mailgate

import (
	"encoding/base64"
	"strings"
	"testing"

	"golang.org/x/text/encoding/charmap"
)

const iin = "900515300018" // the made-up IIN of the tests

func cp1251(t *testing.T, text string) string {
	t.Helper()
	encoded, err := charmap.Windows1251.NewEncoder().String(text)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestALetterWithEveryKindOfPart(t *testing.T) {
	subject := "=?windows-1251?B?" + base64.StdEncoding.EncodeToString([]byte(cp1251(t, "Список студентов"))) + "?="
	attachment := base64.StdEncoding.EncodeToString([]byte("ФИО;ИИН\r\nСейткали Алия;" + iin + "\r\n"))
	inner := "From: dean@kaztbu.edu.kz\r\nSubject: Ведомость\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nВедомость группы ИС-21\r\n"
	raw := "From: =?utf-8?B?" + base64.StdEncoding.EncodeToString([]byte("Айгерим")) + "?= <Aigerim@KazTBU.edu.kz>\r\n" +
		"To: someone@gmail.com, \"Дек\" <dean@kaztbu.edu.kz>\r\n" +
		"Subject: " + subject + "\r\n" +
		"Message-ID: <abc@kaztbu.edu.kz>\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"outer\"\r\n\r\n" +
		"--outer\r\nContent-Type: multipart/alternative; boundary=\"inner\"\r\n\r\n" +
		"--inner\r\nContent-Type: text/plain; charset=windows-1251\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n" +
		qp(cp1251(t, "Добрый день, во вложении список.")) + "\r\n" +
		"--inner\r\nContent-Type: text/html; charset=utf-8\r\n\r\n<html><head><style>p{color:red}</style></head><body><p>Добрый&nbsp;день</p><script>x()</script></body></html>\r\n" +
		"--inner--\r\n" +
		"--outer\r\nContent-Type: text/csv; name=\"=?utf-8?B?" + base64.StdEncoding.EncodeToString([]byte("список.csv")) + "?=\"\r\nContent-Disposition: attachment\r\nContent-Transfer-Encoding: base64\r\n\r\n" +
		attachment + "\r\n" +
		"--outer\r\nContent-Type: message/rfc822\r\nContent-Disposition: attachment; filename=\"forwarded.eml\"\r\n\r\n" + inner + "\r\n" +
		"--outer--\r\n"
	letter, err := Parse([]byte(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if letter.From != "aigerim@kaztbu.edu.kz" || letter.Subject != "Список студентов" || letter.MessageID != "abc@kaztbu.edu.kz" {
		t.Errorf("headers: %q %q %q", letter.From, letter.Subject, letter.MessageID)
	}
	if strings.Join(letter.Recipients, ",") != "someone@gmail.com,dean@kaztbu.edu.kz" {
		t.Errorf("recipients from the headers: %v", letter.Recipients)
	}
	for _, want := range []string{"Добрый день, во вложении список.", "Добрый день", "Ведомость группы ИС-21"} {
		if !strings.Contains(letter.Text, want) {
			t.Errorf("text has no %q: %q", want, letter.Text)
		}
	}
	if strings.Contains(letter.Text, "color:red") || strings.Contains(letter.Text, "x()") {
		t.Errorf("styles and scripts of HTML are no text: %q", letter.Text)
	}
	if len(letter.Files) != 2 || letter.Files[0].Name != "список.csv" || !strings.Contains(string(letter.Files[0].Data), iin) || letter.Files[1].Name != "forwarded.eml" {
		t.Fatalf("files: %+v", letter.Files)
	}
	if len(letter.Problems) != 0 || letter.SHA256 == "" || letter.Size != len(raw) {
		t.Errorf("problems %v, digest %q, size %d", letter.Problems, letter.SHA256, letter.Size)
	}
	// The envelope names the recipients when the mail server gives them (Bcc is in no header).
	letter, err = Parse([]byte(raw), []string{"<Hidden@Gmail.com>", "someone@gmail.com"})
	if err != nil || strings.Join(letter.Recipients, ",") != "hidden@gmail.com,someone@gmail.com" {
		t.Errorf("recipients of the envelope: %v %v", letter.Recipients, err)
	}
}

func qp(text string) string {
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		c := text[i]
		if c >= 0x80 || c == '=' {
			out.WriteString("=" + strings.ToUpper(string("0123456789abcdef"[c>>4])+string("0123456789abcdef"[c&15])))
		} else {
			out.WriteByte(c)
		}
	}
	return out.String()
}

func TestAPlainLetterAndABrokenOne(t *testing.T) {
	letter, err := Parse([]byte("From: a@kaztbu.edu.kz\nTo: b@gmail.com\nSubject: ИИН\n\nИИН "+iin+"\n"), nil)
	if err != nil || !strings.Contains(letter.Text, iin) || letter.Subject != "ИИН" || len(letter.Files) != 0 {
		t.Fatalf("plain letter: %+v %v", letter, err)
	}
	// A multipart without its boundary: read as text, said to be damaged.
	letter, err = Parse([]byte("From: a@kaztbu.edu.kz\r\nContent-Type: multipart/mixed\r\n\r\nИИН "+iin+"\r\n"), nil)
	if err != nil || !strings.Contains(letter.Text, iin) || len(letter.Problems) == 0 {
		t.Errorf("broken multipart: %+v %v", letter, err)
	}
	if _, err := Parse([]byte("no headers at all"), nil); err == nil {
		t.Error("a text that is no letter was read as one")
	}
}

func TestTheMarkOfALetterLetGo(t *testing.T) {
	t.Setenv("DLP_EVIDENCE_KEY", base64.URLEncoding.EncodeToString(make([]byte, 32)))
	mark := func(gateway, sender, attempt, raw string, recipients ...string) string {
		t.Helper()
		value, err := releaseMark("held-1", gateway, sender, attempt, recipients, []byte(raw))
		if err != nil {
			t.Fatal(err)
		}
		return value
	}
	raw := "Subject: a\n\nтекст"
	proof := mark("g1", "a@x", "first", raw, "b@x", "c@x")
	if proof != mark("g1", "a@x", "first", "Subject: a\r\n\r\nтекст\r\n", "c@x", "b@x", "b@x") {
		t.Fatal("SMTP line normalization or recipient ordering changed the mark")
	}
	for _, other := range []string{
		mark("g2", "a@x", "first", raw, "b@x", "c@x"),
		mark("g1", "d@x", "first", raw, "b@x", "c@x"),
		mark("g1", "a@x", "second", raw, "b@x", "c@x"),
		mark("g1", "a@x", "first", raw, "b@x"),
		mark("g1", "a@x", "first", raw+" edited", "b@x", "c@x"),
	} {
		if proof == other {
			t.Fatal("changed delivery binding kept the same mark")
		}
	}
}

func TestTheSameLetterIsKnownAgain(t *testing.T) {
	letter := &Letter{Subject: "s", Text: "t", Recipients: []string{"b@x", "a@x"}, Files: []Attachment{{Name: "f", Data: []byte("1")}}}
	again := &Letter{Subject: "s", Text: "t", Recipients: []string{"a@x", "b@x"}, Files: []Attachment{{Name: "f", Data: []byte("1")}}}
	other := &Letter{Subject: "s", Text: "t", Recipients: []string{"a@x", "b@x"}, Files: []Attachment{{Name: "f", Data: []byte("2")}}}
	if contentKey("g", "s@x", letter) != contentKey("g", "s@x", again) || contentKey("g", "s@x", letter) == contentKey("g", "s@x", other) ||
		contentKey("g", "s@x", letter) == contentKey("g2", "s@x", letter) {
		t.Error("content keys")
	}
}
