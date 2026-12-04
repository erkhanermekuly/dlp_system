package pdfdoc

import (
	"bytes"
	"strings"
	"testing"
	"unicode"
)

// paper is a document as the reports and the journals are: the head of the organisation, the title with a number.
func paper(title, subject string, landscape bool) *Doc {
	return NewOfficial(Official{Organization: "Казахский университет технологии и бизнеса", Unit: "Служба информационной безопасности", City: "г. Астана",
		Title: title, Subject: subject, Lines: []string{"за период с 27.10.2026 по 26.11.2026"}, Footer: "Отчёт № DLP-О-2026/000004", Landscape: landscape,
		TableSize: 10.5})
}

func TestDocument(t *testing.T) {
	doc := paper("ОТЧЁТ № DLP-О-2026/000004 от «26» ноября 2026 г.", "о привилегированных ролях", false)
	doc.Heading("Учётные записи")
	doc.Fields([][2]string{{"Организация", "Қазақ технология және бизнес университеті"}, {"Пустое поле", ""}})
	doc.Paragraph(strings.Repeat("Длинный текст абзаца, который переносится на следующие строки. ", 20))
	rows := [][]string{}
	for i := 0; i < 120; i++ {
		rows = append(rows, []string{"admin", "Администратор", "2026-11-18T09:00:00", "Изменение прав доступа с длинным пояснением, которое переносится"})
	}
	doc.Table([]string{"Логин", "Роль", "Время", "Изменение"}, []float64{1, 1, 1.2, 2.5}, rows)
	doc.Table([]string{"Пустая таблица"}, []float64{1}, nil)
	doc.Sign("Специалист по ИБ", "Ахметова Д. К.")
	doc.Note("Документ сформирован DLP-системой.")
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
	doc := paper("Инцидент "+odd, odd, true)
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

// A long incident resolution continues under the repeated header. The ending and the following row must both print.
func TestTallTableRowContinues(t *testing.T) {
	resolution := string([]rune(strings.Repeat("Итог расследования с подробным описанием обстоятельств. ", 100))[:4995]) + " TAIL"
	row := func(number, resolution string) []string {
		return []string{number, "2026-11-18T09:00:00", "PC-01", "Бухгалтерия", "ИИН", "high", "closed", "admin", resolution, "3", "2026-11-18T10:00:00"}
	}
	doc := paper("ЖУРНАЛ УЧЁТА ИНЦИДЕНТОВ DLP-СИСТЕМЫ", "Выписка № DLP-Ж-2026/000001 от «26» ноября 2026 г.", true)
	doc.pdf.SetCompression(false)
	doc.Table([]string{"Номер", "Создан UTC", "Компьютер", "Подразделение", "Политика", "Критичность", "Статус", "Ответственный", "Итог расследования", "Событий", "Обновлён UTC"},
		[]float64{1.1, 1.4, 1.1, 1.2, 1.6, 0.8, 0.9, 1, 1.6, 0.6, 1.4}, [][]string{row("INC-0001", resolution), row("INC-0002", "DONE")})
	if pages := doc.pdf.PageCount(); pages < 4 {
		t.Fatalf("long row fit in only %d pages", pages)
	}
	if y := doc.pdf.GetY(); y > doc.pageBottom() {
		t.Fatalf("the table ends below the page: %.1f mm", y)
	}
	data, err := doc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(data, []byte("\x00T\x00A\x00I\x00L")) || !bytes.Contains(data, []byte("\x00D\x00O\x00N\x00E")) {
		t.Fatal("the end of the long cell or the following row was lost")
	}
}

func TestCutForPrintedForm(t *testing.T) {
	// The cut keeps as many lines as asked, and its last line still fits the column with «…» added.
	check := paper("Проверка", "", false)
	check.pdf.SetFont(check.look.face, "", 8)
	lines := check.pdf.SplitText(strings.Repeat("Итог расследования с подробным описанием обстоятельств. ", 10), 30)
	cut := check.cut(lines, 30, 5)
	if len(cut) != 5 || !strings.HasSuffix(cut[4], "…") || len(check.pdf.SplitText(cut[4], 30)) != 1 || cut[3] != lines[3] {
		t.Fatalf("cut: %q", cut)
	}
	if whole := check.cut(lines[:3], 30, 5); len(whole) != 3 || strings.HasSuffix(whole[2], "…") {
		t.Fatalf("a cell that fits is cut: %q", whole)
	}
}

// form is a document as the acts about incidents are: the head, a table of questions and answers of which some are
// left to be written by hand, the lines for signing.
func form(font face) *Doc {
	doc := official(Official{Form: "Форма ДЦРИТ-Ф-16", Organization: "Казахский университет технологии и бизнеса", Unit: "Служба информационной безопасности",
		City: "г. Астана", Title: "АКТ № DLP-А-2026/000017 от «24» ноября 2026 г.", Subject: "рассмотрения события DLP-системы", Footer: "Акт № DLP-А-2026/000017",
		Size: 17}, font)
	rows := [][2]string{}
	for i := 0; i < 19; i++ {
		answer := ""
		if i%2 == 0 {
			answer = "Қазақ технология және бизнес университеті\nПодразделение: Бухгалтерия; рабочее место BUH-PC-07 (10.20.30.47)"
		}
		rows = append(rows, [2]string{"Категория информации: персональные данные (в том числе биометрические), служебная, конфиденциальная, общедоступная", answer})
	}
	doc.Form([3]string{"№", "Сведения", "Значение"}, rows)
	doc.Text("Приложения: выгрузка из DLP-системы на 1 л.; объяснение работника на ___ л.", "L", false)
	doc.Sign("Специалист по ИБ", "Ахметова Д. К.")
	doc.Sign("Работник", "")
	return doc
}

// An official document is set in Tinos where the server has no Times New Roman: the embedded faces write Russian and
// Kazakh, a row of the form is never torn between pages, and the document ends inside its page.
func TestOfficialFormInTheEmbeddedFace(t *testing.T) {
	tinos := face{family: "Tinos", name: "Tinos", regular: tinosRegular, bold: tinosBold}
	if !usable(tinos.regular, tinos.bold) {
		t.Fatal("the embedded faces cannot write a document")
	}
	if usable([]byte("not a font at all"), tinos.bold) {
		t.Fatal("a damaged font file passed for a usable one")
	}
	doc := form(tinos)
	if pages := doc.pdf.PageCount(); pages < 3 {
		t.Fatalf("pages: %d; nineteen rows of this size take several", pages)
	}
	if y := doc.pdf.GetY(); y > doc.pageBottom() {
		t.Fatalf("the document ends below the page: %.1f mm", y)
	}
	data, err := doc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if lower := bytes.ToLower(data); !bytes.HasPrefix(data, []byte("%PDF-")) || !bytes.Contains(lower, []byte("tinos")) || bytes.Contains(lower, []byte("roboto")) {
		t.Fatalf("not a PDF set in Tinos: %d bytes", len(data))
	}
}

// Tinos has the letter widths of Times New Roman, so a document takes the same pages in both; checked where the
// computer has Times New Roman.
func TestTheEmbeddedFaceLaysOutLikeTimesNewRoman(t *testing.T) {
	times := serif()
	if times.name != "Times New Roman" {
		t.Skip("no Times New Roman on this computer")
	}
	inTimes, inTinos := form(times), form(face{family: "Tinos", name: "Tinos", regular: tinosRegular, bold: tinosBold})
	if a, b := inTimes.pdf.PageCount(), inTinos.pdf.PageCount(); a != b {
		t.Fatalf("pages: %d in Times New Roman, %d in Tinos", a, b)
	}
	if a, b := inTimes.pdf.GetY(), inTinos.pdf.GetY(); a-b > 1 || b-a > 1 {
		t.Fatalf("the documents end at %.1f mm and %.1f mm", a, b)
	}
}
