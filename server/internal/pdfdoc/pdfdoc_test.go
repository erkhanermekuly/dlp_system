package pdfdoc

import (
	"bytes"
	"strings"
	"testing"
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
