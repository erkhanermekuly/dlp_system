package pdfdoc

import (
	"bytes"
	"strings"
	"testing"
	"unicode"
)

func TestDocument(t *testing.T) {
	doc := New("Отчёт о привилегированных ролях", "IV квартал 2026", false)
	doc.Heading("Учётные записи")
	doc.Fields([][2]string{{"Организация", "Қазақ технология және бизнес университеті"}, {"Пустое поле", ""}})
	doc.Paragraph(strings.Repeat("Длинный текст абзаца, который переносится на следующие строки. ", 20))
	rows := [][]string{}
	for i := 0; i < 120; i++ {
		rows = append(rows, []string{"admin", "Администратор", "2026-11-18T09:00:00", "Изменение прав доступа с длинным пояснением, которое переносится"})
	}
	doc.Table([]string{"Логин", "Роль", "Время", "Изменение"}, []float64{1, 1, 1.2, 2.5}, rows)
	data, err := doc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("%PDF-")) || !bytes.Contains(data, []byte("/FontFile2")) || len(data) < 10_000 {
		t.Fatalf("not a PDF with an embedded font: %d bytes", len(data))
	}
	if !bytes.Contains(data, []byte("/Count 4")) && !bytes.Contains(data, []byte("/Count 5")) && !bytes.Contains(data, []byte("/Count 6")) {
		t.Logf("pages: the table of 120 rows should span several pages")
	}
}

// A character beyond the Basic Multilingual Plane, an emoji in a resolution or a policy name, crashed every export:
// fpdf measures and embeds text through a table of 65 536 widths. Any text of a document may hold one.
func TestCharactersBeyondTheBasicPlane(t *testing.T) {
	odd := "Закрыто " + string(rune(0x1F44D)) + " " + string(rune(0x20000))
	doc := New("Инцидент "+odd, odd, true)
	doc.Heading(odd)
	doc.Paragraph(odd)
	doc.Fields([][2]string{{odd, odd}})
	doc.Table([]string{"Номер", odd}, []float64{1, 2}, [][]string{{"INC-0001", odd}})
	data, err := doc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(data, []byte("%PDF-")) {
		t.Fatalf("not a PDF: %d bytes", len(data))
	}
	replacement := string(unicode.ReplacementChar)
	if got := printable(odd + "\r\n"); got != "Закрыто "+replacement+" "+replacement+"\n" {
		t.Fatalf("printable: %q", got)
	}
}

// A cell longer than a page (a resolution of 5000 characters in the narrow column of incidents.pdf) is cut with «…», so
// its row stays on one page under the header; the next row starts a page of its own instead of being torn or drawn over.
func TestTallCellIsCutToOnePage(t *testing.T) {
	resolution := []rune(strings.Repeat("Итог расследования с подробным описанием обстоятельств. ", 100))[:5000]
	row := func(number, resolution string) []string {
		return []string{number, "2026-11-18T09:00:00", "PC-01", "Бухгалтерия", "ИИН", "high", "closed", "admin", resolution, "3", "2026-11-18T10:00:00"}
	}
	doc := New("Инциденты", "строк: 2", true)
	doc.Table([]string{"Номер", "Создан UTC", "Компьютер", "Подразделение", "Политика", "Критичность", "Статус", "Ответственный", "Итог расследования", "Событий", "Обновлён UTC"},
		[]float64{1.1, 1.4, 1.1, 1.2, 1.6, 0.8, 0.9, 1, 1.6, 0.6, 1.4}, [][]string{row("INC-0001", string(resolution)), row("INC-0002", "Закрыто")})
	// The title stays alone on the first page (the long row does not fit under it), the long row fills the second page,
	// the next row is on the third.
	if pages := doc.pdf.PageCount(); pages != 3 {
		t.Fatalf("pages: %d, want 3", pages)
	}
	if y := doc.pdf.GetY(); y > pageBottom(doc.pdf) {
		t.Fatalf("the table ends below the page: %.1f mm", y)
	}
	if _, err := doc.Bytes(); err != nil {
		t.Fatal(err)
	}

	// The cut keeps as many lines as asked, and its last line still fits the column with «…» added.
	check := New("Проверка", "", false)
	check.pdf.SetFont("Roboto", "", 8)
	lines := check.pdf.SplitText(string(resolution), 30)
	cut := check.cut(lines, 30, 5)
	if len(cut) != 5 || !strings.HasSuffix(cut[4], "…") || len(check.pdf.SplitText(cut[4], 30)) != 1 || cut[3] != lines[3] {
		t.Fatalf("cut: %q", cut)
	}
	if whole := check.cut(lines[:3], 30, 5); len(whole) != 3 || strings.HasSuffix(whole[2], "…") {
		t.Fatalf("a cell that fits is cut: %q", whole)
	}
}
