// Package pdfdoc writes the PDF documents of the console (ТЗ UI-05): exports of events and incidents, the quarterly
// report on privileged roles, the information for notifying the authorised body of a breach of personal data. Text
// is set in Roboto (Apache License 2.0, embedded), which has every letter of Russian and Kazakh.
package pdfdoc

import (
	"bytes"
	_ "embed"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/go-pdf/fpdf"
)

//go:embed fonts/Roboto-Regular.ttf
var regular []byte

//go:embed fonts/Roboto-Bold.ttf
var bold []byte

// Doc is a document being written: A4, portrait unless Landscape was asked for.
type Doc struct {
	pdf   *fpdf.Fpdf
	width float64 // of the text area, mm
}

const margin = 15.0

// printable is a text as the embedded fonts can set it. fpdf keeps the widths of a font in a table of the 65 536
// characters of the Basic Multilingual Plane and indexes it with every character it measures or embeds, so one character
// beyond it (an emoji in a resolution, a rare ideograph) crashed the whole export; it is printed as the replacement
// character U+FFFD, which Roboto has. A carriage return is dropped, as MultiCell always did.
func printable(text string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r > 0xFFFF:
			return unicode.ReplacementChar
		case r == '\r':
			return -1
		}
		return r
	}, text)
}

// New starts a document with a title line and the moment it was made.
func New(title, subtitle string, landscape bool) *Doc {
	title, subtitle = printable(title), printable(subtitle)
	orientation := "P"
	if landscape {
		orientation = "L"
	}
	pdf := fpdf.New(orientation, "mm", "A4", "")
	pdf.SetCompression(true)
	pdf.AddUTF8FontFromBytes("Roboto", "", regular)
	pdf.AddUTF8FontFromBytes("Roboto", "B", bold)
	pdf.SetMargins(margin, margin, margin)
	pdf.SetAutoPageBreak(true, margin)
	pdf.SetTitle(title, true)
	pdf.SetCreator("University DLP", true)
	pageWidth, _ := pdf.GetPageSize()
	d := &Doc{pdf: pdf, width: pageWidth - 2*margin}
	pdf.SetFooterFunc(func() {
		pdf.SetY(-10)
		pdf.SetFont("Roboto", "", 7)
		pdf.SetTextColor(110, 110, 110)
		pdf.CellFormat(0, 4, fmt.Sprintf("University DLP · %s · страница %d", title, pdf.PageNo()), "", 0, "C", false, 0, "")
	})
	pdf.AddPage()
	pdf.SetFont("Roboto", "B", 14)
	pdf.MultiCell(0, 7, title, "", "L", false)
	pdf.SetFont("Roboto", "", 8.5)
	pdf.SetTextColor(90, 90, 90)
	line := "Сформировано " + time.Now().UTC().Format("02.01.2006 15:04") + " UTC"
	if subtitle != "" {
		line = subtitle + " · " + line
	}
	pdf.MultiCell(0, 5, line, "", "L", false)
	pdf.SetTextColor(0, 0, 0)
	pdf.Ln(2)
	return d
}

// Official is the head of an official document of the university: who issues it, what it is, its number, date and place.
type Official struct {
	Organization string // «Казахский университет технологии и бизнеса»
	Unit         string // «Служба информационной безопасности»
	Title        string // «АКТ»
	Subject      string // «о выявлении инцидента информационной безопасности»
	SubjectKK    string // the same in Kazakh, under it
	Number       string // registration number
	Date         string // «24.11.2026»
	City         string // «г. Астана»
	Footer       string // at the bottom of every page, before «стр. N из M»
}

// NewOfficial starts an official document: the issuer centred at the top, the title with its number, the place and the
// date, and on every page the footer with the number and «стр. N из M».
func NewOfficial(o Official) *Doc {
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetCompression(true)
	pdf.AddUTF8FontFromBytes("Roboto", "", regular)
	pdf.AddUTF8FontFromBytes("Roboto", "B", bold)
	pdf.SetMargins(20, margin, 15)
	pdf.SetAutoPageBreak(true, margin+4)
	pdf.SetTitle(printable(o.Title+" "+o.Subject+" № "+o.Number), true)
	pdf.SetCreator("University DLP", true)
	pdf.SetSubject(printable(o.Number), true)
	pdf.AliasNbPages("{nb}")
	pageWidth, _ := pdf.GetPageSize()
	d := &Doc{pdf: pdf, width: pageWidth - 20 - 15}
	footer := printable(o.Footer)
	pdf.SetFooterFunc(func() {
		pdf.SetY(-12)
		pdf.SetFont("Roboto", "", 7)
		pdf.SetTextColor(110, 110, 110)
		pdf.CellFormat(0, 4, fmt.Sprintf("%s · стр. %d из {nb}", footer, pdf.PageNo()), "T", 0, "C", false, 0, "")
		pdf.SetTextColor(0, 0, 0)
	})
	pdf.AddPage()
	pdf.SetFont("Roboto", "B", 11)
	pdf.MultiCell(0, 5.5, printable(strings.ToUpper(o.Organization)), "", "C", false)
	pdf.SetFont("Roboto", "", 9.5)
	pdf.MultiCell(0, 5, printable(o.Unit), "B", "C", false)
	pdf.Ln(6)
	pdf.SetFont("Roboto", "B", 14)
	pdf.MultiCell(0, 7, printable(o.Title+" № "+o.Number), "", "C", false)
	pdf.SetFont("Roboto", "B", 11)
	pdf.MultiCell(0, 6, printable(o.Subject), "", "C", false)
	if o.SubjectKK != "" {
		pdf.SetFont("Roboto", "", 9)
		pdf.SetTextColor(80, 80, 80)
		pdf.MultiCell(0, 5, printable(o.SubjectKK), "", "C", false)
		pdf.SetTextColor(0, 0, 0)
	}
	pdf.Ln(3)
	pdf.SetFont("Roboto", "", 10)
	half := d.width / 2
	pdf.CellFormat(half, 6, printable(o.City), "", 0, "L", false, 0, "")
	pdf.CellFormat(half, 6, printable(o.Date), "", 1, "R", false, 0, "")
	pdf.Ln(2)
	return d
}

// Numbered is a numbered list, each item wrapped under its number.
func (d *Doc) Numbered(items []string) {
	d.pdf.SetFont("Roboto", "", 9.5)
	indent := 6.0
	for n, item := range items {
		x, y := d.pdf.GetX(), d.pdf.GetY()
		d.pdf.CellFormat(indent, 5, fmt.Sprintf("%d.", n+1), "", 0, "L", false, 0, "")
		d.pdf.SetXY(x+indent, y)
		d.pdf.MultiCell(d.width-indent, 5, printable(item), "", "L", false)
		d.pdf.SetX(x)
	}
	d.pdf.Ln(1)
}

// Note is small grey text: what the document does not contain, how it was made.
func (d *Doc) Note(text string) {
	d.pdf.SetFont("Roboto", "", 8)
	d.pdf.SetTextColor(90, 90, 90)
	d.pdf.MultiCell(0, 4.2, printable(text), "", "L", false)
	d.pdf.SetTextColor(0, 0, 0)
	d.pdf.Ln(1)
}

// Blank is ruled lines to be filled in by hand.
func (d *Doc) Blank(label string, lines int) {
	d.pdf.SetFont("Roboto", "B", 9)
	d.pdf.MultiCell(0, 5, printable(label), "", "L", false)
	for i := 0; i < lines; i++ {
		d.pdf.CellFormat(d.width, 7, "", "B", 1, "L", false, 0, "")
	}
	d.pdf.Ln(2)
}

// Signatures are the lines for signing: a role, then the line for the signature, the name and the date, captioned.
// Each block stays on one page.
func (d *Doc) Signatures(roles [][2]string) {
	for _, role := range roles {
		if d.pdf.GetY()+19 > pageBottom(d.pdf) {
			d.pdf.AddPage()
		}
		d.pdf.SetFont("Roboto", "B", 9)
		d.pdf.MultiCell(0, 5, printable(role[0]), "", "L", false)
		d.pdf.Ln(4)
		x, y := d.pdf.GetX(), d.pdf.GetY()
		sign, name := d.width*0.3, d.width*0.4
		d.pdf.SetFont("Roboto", "", 9)
		d.pdf.CellFormat(sign, 5, "", "B", 0, "L", false, 0, "")
		d.pdf.CellFormat(4, 5, "", "", 0, "L", false, 0, "")
		d.pdf.CellFormat(name, 5, printable(role[1]), "B", 0, "C", false, 0, "")
		d.pdf.CellFormat(4, 5, "", "", 0, "L", false, 0, "")
		d.pdf.CellFormat(d.width-sign-name-8, 5, "«___» __________ 20__ г.", "", 1, "R", false, 0, "")
		d.pdf.SetXY(x, y+5)
		d.pdf.SetFont("Roboto", "", 6.5)
		d.pdf.SetTextColor(110, 110, 110)
		d.pdf.CellFormat(sign, 3.5, "(подпись)", "", 0, "C", false, 0, "")
		d.pdf.CellFormat(4, 3.5, "", "", 0, "L", false, 0, "")
		d.pdf.CellFormat(name, 3.5, "(фамилия, инициалы)", "", 1, "C", false, 0, "")
		d.pdf.SetTextColor(0, 0, 0)
		d.pdf.Ln(3)
	}
}

// Heading is a section heading.
func (d *Doc) Heading(text string) {
	d.pdf.Ln(2)
	d.pdf.SetFont("Roboto", "B", 11)
	d.pdf.MultiCell(0, 6, printable(text), "", "L", false)
	d.pdf.Ln(1)
}

// Paragraph is plain text, wrapped.
func (d *Doc) Paragraph(text string) {
	d.pdf.SetFont("Roboto", "", 9.5)
	d.pdf.MultiCell(0, 5, printable(text), "", "L", false)
	d.pdf.Ln(1)
}

// Fields is a list of «name: value» lines with the names in a column.
func (d *Doc) Fields(pairs [][2]string) {
	label := d.width * 0.32
	for _, pair := range pairs {
		name, value := printable(pair[0]), printable(pair[1])
		if strings.TrimSpace(value) == "" {
			value = "—"
		}
		d.pdf.SetFont("Roboto", "B", 9)
		lines := d.pdf.SplitText(value, d.width-label)
		height := 5 * float64(max(1, len(lines)))
		if d.pdf.GetY()+height > pageBottom(d.pdf) {
			d.pdf.AddPage()
		}
		x, y := d.pdf.GetX(), d.pdf.GetY()
		d.pdf.MultiCell(label, 5, name, "", "L", false)
		d.pdf.SetXY(x+label, y)
		d.pdf.SetFont("Roboto", "", 9)
		d.pdf.MultiCell(d.width-label, 5, value, "", "L", false)
		d.pdf.SetY(max(d.pdf.GetY(), y+5))
	}
	d.pdf.Ln(1)
}

func pageBottom(pdf *fpdf.Fpdf) float64 {
	_, height := pdf.GetPageSize()
	return height - margin
}

// The lines of a table: the header and one line of text in a row, mm.
const (
	headerHeight = 6.0
	lineHeight   = 4.5
)

// Table writes rows under a header; widths are shares of the text width (they need not add up to one). A row is never
// split between pages: one that does not fit on this page starts the next, under the header again, and a cell too long
// for a whole page is cut short with «…».
func (d *Doc) Table(header []string, widths []float64, rows [][]string) {
	total := 0.0
	for _, w := range widths {
		total += w
	}
	columns := make([]float64, len(widths))
	for i, w := range widths {
		columns[i] = d.width * w / total
	}
	drawHeader := func() {
		d.pdf.SetFont("Roboto", "B", 8)
		d.pdf.SetFillColor(232, 236, 242)
		for i, name := range header {
			d.pdf.CellFormat(columns[i], headerHeight, printable(name), "1", 0, "L", true, 0, "")
		}
		d.pdf.Ln(-1)
		d.pdf.SetFont("Roboto", "", 8)
	}
	// start draws the header where rows of this height begin: on a new page when they would not fit under it here.
	start := func(height float64) {
		if d.pdf.GetY()+headerHeight+height > pageBottom(d.pdf) {
			d.pdf.AddPage()
		}
		drawHeader()
	}
	// The most lines a row may have: as many as fit on a page under the header.
	room := max(1, int((pageBottom(d.pdf)-margin-headerHeight)/lineHeight))
	d.pdf.SetFont("Roboto", "", 8)
	if len(rows) == 0 {
		start(6)
		d.pdf.CellFormat(d.width, 6, "Нет записей", "1", 1, "L", false, 0, "")
		return
	}
	for n, row := range rows {
		// The lines are measured once and drawn as measured, so the row is exactly as tall as the space kept for it.
		cells := make([][]string, len(columns))
		height := lineHeight
		for i := range columns {
			cell := ""
			if i < len(row) {
				cell = printable(row[i])
			}
			cells[i] = d.cut(d.pdf.SplitText(cell, columns[i]-2), columns[i]-2, room)
			height = max(height, float64(len(cells[i]))*lineHeight)
		}
		if n == 0 || d.pdf.GetY()+height > pageBottom(d.pdf) {
			start(height)
		}
		// The row fits where it starts: nothing may turn the page in its middle.
		d.pdf.SetAutoPageBreak(false, margin)
		x, y := d.pdf.GetX(), d.pdf.GetY()
		for i, width := range columns {
			d.pdf.Rect(x, y, width, height, "D")
			for line, text := range cells[i] {
				d.pdf.SetXY(x+1, y+float64(line)*lineHeight)
				d.pdf.CellFormat(width-2, lineHeight, text, "", 0, "L", false, 0, "")
			}
			x += width
		}
		d.pdf.SetAutoPageBreak(true, margin)
		left, _, _, _ := d.pdf.GetMargins()
		d.pdf.SetXY(left, y+height)
	}
	d.pdf.Ln(2)
}

// cut keeps the first room lines of a cell of this width; when lines are left out, the last line kept ends with «…».
func (d *Doc) cut(lines []string, width float64, room int) []string {
	if len(lines) <= room {
		return lines
	}
	last := []rune(lines[room-1])
	for len(last) > 0 && len(d.pdf.SplitText(string(last)+"…", width)) > 1 {
		last = last[:len(last)-1]
	}
	return append(lines[:room-1:room-1], strings.TrimRight(string(last), " ")+"…")
}

// Bytes finishes the document.
func (d *Doc) Bytes() ([]byte, error) {
	var out bytes.Buffer
	if err := d.pdf.Output(&out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
