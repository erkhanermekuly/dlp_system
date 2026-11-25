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
	look  look
	// The top and the bottom margin, mm: where text starts on a page and where it must end.
	top, bottom float64
}

// look is how a document is set: its font, the sizes of its parts (points) and the heights of their lines (mm).
type look struct {
	face                                                    string
	heading, body, field, table, note                       float64
	headingLine, bodyLine, tableLine, tableHeader, noteLine float64
	// tinted: notes are grey and the header of a table is filled, as in the reports; an official document is black on white.
	tinted bool
}

// The reports and exports of the console: small sans-serif text, many columns.
var reportLook = look{face: "Roboto", heading: 11, body: 9.5, field: 9, table: 8, note: 8,
	headingLine: 6, bodyLine: 5, tableLine: 4.5, tableHeader: 6, noteLine: 4.2, tinted: true}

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
	d := &Doc{pdf: pdf, width: pageWidth - 2*margin, look: reportLook, top: margin, bottom: margin}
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

// Official is the head of an official document of the university: the code of its form, who issues it, its title with
// the number and the date, what it is about, and the place.
type Official struct {
	Form         string  // «Форма ДЦРИТ-Ф-16», in the upper right corner
	Organization string  // «Казахский университет технологии и бизнеса»
	Unit         string  // «Служба информационной безопасности»
	Title        string  // «АКТ № DLP-А-2026/000001 от «25» ноября 2026 г.»
	Subject      string  // «рассмотрения события DLP-системы»
	City         string  // «г. Астана»
	Footer       string  // at the bottom of every page, before «стр. N из M»
	Size         float64 // of the text, points; 14 when not given
}

// The margins of an official document, mm: a wider left one for the binding.
const (
	officialLeft   = 25.0
	officialRight  = 15.0
	officialTop    = 20.0
	officialBottom = 22.0
)

// lineOf is the height of a line of text of a size, mm: the size and a seventh of it between the lines.
func lineOf(size float64) float64 { return size * 0.3528 * 1.17 }

// NewOfficial starts an official document, set in Times New Roman (see serif.go): the form and the issuer at the top,
// the title, and on every page the footer with «стр. N из M».
func NewOfficial(o Official) *Doc { return official(o, serif()) }

// official starts an official document in the faces given.
func official(o Official, font face) *Doc {
	if o.Size <= 0 {
		o.Size = 14
	}
	small := max(9, o.Size*0.6)
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.SetCompression(true)
	pdf.AddUTF8FontFromBytes(font.family, "", font.regular)
	pdf.AddUTF8FontFromBytes(font.family, "B", font.bold)
	pdf.SetMargins(officialLeft, officialTop, officialRight)
	pdf.SetAutoPageBreak(true, officialBottom)
	pdf.SetTitle(printable(o.Title+" "+o.Subject), true)
	pdf.SetCreator("University DLP", true)
	pdf.SetSubject(printable(o.Footer), true)
	pdf.SetDrawColor(0, 0, 0)
	pdf.SetLineWidth(0.25)
	pdf.AliasNbPages("{nb}")
	pageWidth, _ := pdf.GetPageSize()
	d := &Doc{pdf: pdf, width: pageWidth - officialLeft - officialRight, top: officialTop, bottom: officialBottom, look: look{face: font.family,
		heading: o.Size, body: o.Size, field: o.Size, table: max(9, o.Size*0.65), note: small,
		headingLine: lineOf(o.Size), bodyLine: lineOf(o.Size), tableLine: lineOf(max(9, o.Size*0.65)), tableHeader: lineOf(max(9, o.Size*0.65)) + 1.5,
		noteLine: lineOf(small)}}
	footer := printable(o.Footer)
	pdf.SetFooterFunc(func() {
		pdf.SetY(-14)
		pdf.SetFont(font.family, "", small)
		pdf.CellFormat(0, lineOf(small), fmt.Sprintf("%s · стр. %d из {nb}", footer, pdf.PageNo()), "", 0, "C", false, 0, "")
	})
	pdf.AddPage()
	line := lineOf(o.Size)
	if o.Form != "" {
		pdf.SetFont(font.family, "", o.Size)
		pdf.MultiCell(0, line, printable(o.Form), "", "R", false)
		pdf.Ln(line / 2)
	}
	d.centred(strings.ToUpper(o.Organization), true)
	if o.Unit != "" {
		d.centred(o.Unit, false)
	}
	if o.City != "" {
		d.centred(o.City, false)
	}
	pdf.Ln(line)
	d.centred(o.Title, true)
	d.centred(o.Subject, true)
	pdf.Ln(line / 2)
	return d
}

// centred writes a line of the head in the middle of the page. A text that takes several lines is set in lines of
// about one length: a name is not left with a single word on its last line.
func (d *Doc) centred(text string, bold bool) {
	style := ""
	if bold {
		style = "B"
	}
	d.pdf.SetFont(d.look.face, style, d.look.body)
	text = printable(text)
	width := d.width
	if lines := len(d.pdf.SplitText(text, width)); lines > 1 {
		for narrower := width - 2; narrower > d.width/3 && len(d.pdf.SplitText(text, narrower)) == lines; narrower -= 2 {
			width = narrower
		}
	}
	left, _, _, _ := d.pdf.GetMargins()
	d.pdf.SetX(left + (d.width-width)/2)
	d.pdf.MultiCell(width, d.look.bodyLine, text, "", "C", false)
}

// Note is small grey text: what the document does not contain, how it was made.
func (d *Doc) Note(text string) {
	d.pdf.SetFont(d.look.face, "", d.look.note)
	if d.look.tinted {
		d.pdf.SetTextColor(90, 90, 90)
	}
	d.pdf.MultiCell(0, d.look.noteLine, printable(text), "", "L", false)
	d.pdf.SetTextColor(0, 0, 0)
	d.pdf.Ln(1)
}

// Form is the table of a form: a number, what is asked and the answer in every row, all in the size of the text. A
// row is never split between pages: one that does not fit starts the next page, under the header again. An answer may
// have several paragraphs (line breaks); an empty one leaves the cell to be filled in by hand.
func (d *Doc) Form(header [3]string, rows [][2]string) {
	const pad = 1.6
	line := d.look.bodyLine
	number := max(11, d.pdf.GetStringWidth("00")+2*pad+3)
	asked := (d.width - number) * 0.52
	columns := []float64{number, asked, d.width - number - asked}
	// wrap breaks a text into the lines of a column; the size of the text must be set.
	wrap := func(text string, width float64) []string {
		lines := []string{}
		for _, paragraph := range strings.Split(printable(text), "\n") {
			if strings.TrimSpace(paragraph) == "" {
				lines = append(lines, "")
				continue
			}
			lines = append(lines, d.pdf.SplitText(paragraph, width-2*pad+2)...)
		}
		return lines
	}
	drawHeader := func() {
		d.pdf.SetFont(d.look.face, "B", d.look.body)
		x, y := d.pdf.GetX(), d.pdf.GetY()
		for i, name := range header {
			d.pdf.Rect(x, y, columns[i], line+2*pad, "D")
			d.pdf.SetXY(x, y+pad)
			d.pdf.CellFormat(columns[i], line, printable(name), "", 0, "C", false, 0, "")
			x += columns[i]
		}
		left, _, _, _ := d.pdf.GetMargins()
		d.pdf.SetXY(left, y+line+2*pad)
	}
	room := max(1, int((d.pageBottom()-d.top-3*line-4*pad)/line))
	for n, row := range rows {
		d.pdf.SetFont(d.look.face, "", d.look.body)
		cells := [][]string{{fmt.Sprintf("%d", n+1)}, wrap(row[0], columns[1]), d.cut(wrap(row[1], columns[2]), columns[2]-2*pad+2, room)}
		height := float64(max(len(cells[1]), len(cells[2]), 1))*line + 2*pad
		switch {
		case n == 0:
			// The header is not left alone at the foot of a page.
			if d.pdf.GetY()+line+2*pad+height > d.pageBottom() {
				d.pdf.AddPage()
			}
			drawHeader()
		case d.pdf.GetY()+height > d.pageBottom():
			d.pdf.AddPage()
			drawHeader()
		}
		d.pdf.SetFont(d.look.face, "", d.look.body)
		d.pdf.SetAutoPageBreak(false, d.bottom)
		x, y := d.pdf.GetX(), d.pdf.GetY()
		for i, width := range columns {
			d.pdf.Rect(x, y, width, height, "D")
			align := "L"
			if i == 0 {
				align = "C"
			}
			for at, text := range cells[i] {
				d.pdf.SetXY(x+pad-1, y+pad+float64(at)*line)
				d.pdf.CellFormat(width-2*pad+2, line, text, "", 0, align, false, 0, "")
			}
			x += width
		}
		d.pdf.SetAutoPageBreak(true, d.bottom)
		left, _, _, _ := d.pdf.GetMargins()
		d.pdf.SetXY(left, y+height)
	}
	d.pdf.Ln(line / 2)
}

// Sign is a line for a signature as forms have it: who signs, the signature, the name between slashes and the date —
// «Специалист по ИБ ________ / ________ / «___» ________ 20__ г.», with what each blank is for under it. A name
// that is known is written in. The block stays on one page.
func (d *Doc) Sign(role, name string) {
	line, small := d.look.bodyLine, d.look.note
	if d.pdf.GetY()+2*line+d.look.noteLine+2 > d.pageBottom() {
		d.pdf.AddPage()
	}
	d.pdf.SetFont(d.look.face, "", d.look.body)
	d.pdf.MultiCell(0, line, printable(role), "", "L", false)
	date := "«___» __________ 20___ г."
	dateWidth := d.pdf.GetStringWidth(date) + 2
	slash := d.pdf.GetStringWidth(" / ")
	signature := (d.width - dateWidth - 2*slash - 4) * 0.42
	named := d.width - dateWidth - 2*slash - 4 - signature
	x, y := d.pdf.GetX(), d.pdf.GetY()
	d.pdf.CellFormat(signature, line, "", "B", 0, "L", false, 0, "")
	d.pdf.CellFormat(slash, line, " / ", "", 0, "C", false, 0, "")
	d.pdf.CellFormat(named, line, printable(name), "B", 0, "C", false, 0, "")
	d.pdf.CellFormat(slash, line, " / ", "", 0, "C", false, 0, "")
	d.pdf.CellFormat(0, line, date, "", 1, "R", false, 0, "")
	d.pdf.SetXY(x, y+line)
	d.pdf.SetFont(d.look.face, "", small)
	d.pdf.CellFormat(signature, d.look.noteLine, "(подпись)", "", 0, "C", false, 0, "")
	d.pdf.CellFormat(slash, d.look.noteLine, "", "", 0, "C", false, 0, "")
	d.pdf.CellFormat(named, d.look.noteLine, "(фамилия, инициалы)", "", 0, "C", false, 0, "")
	d.pdf.CellFormat(slash, d.look.noteLine, "", "", 0, "C", false, 0, "")
	d.pdf.CellFormat(0, d.look.noteLine, "(дата)", "", 1, "C", false, 0, "")
	d.pdf.Ln(line / 3)
}

// Text is a paragraph in the size of the text, set to the left («L»), to the right («R») or in the middle («C»),
// bold when asked.
func (d *Doc) Text(text, align string, bold bool) {
	style := ""
	if bold {
		style = "B"
	}
	d.pdf.SetFont(d.look.face, style, d.look.body)
	d.pdf.MultiCell(0, d.look.bodyLine, printable(text), "", align, false)
}

// Space leaves a part of a line of text empty.
func (d *Doc) Space(lines float64) { d.pdf.Ln(d.look.bodyLine * lines) }

// NewPage ends the page.
func (d *Doc) NewPage() { d.pdf.AddPage() }

// Page is the number of the page being written.
func (d *Doc) Page() int { return d.pdf.PageNo() }

// Heading is a section heading.
func (d *Doc) Heading(text string) {
	d.pdf.Ln(2)
	d.pdf.SetFont(d.look.face, "B", d.look.heading)
	d.pdf.MultiCell(0, d.look.headingLine, printable(text), "", "L", false)
	d.pdf.Ln(1)
}

// Paragraph is plain text, wrapped.
func (d *Doc) Paragraph(text string) {
	d.pdf.SetFont(d.look.face, "", d.look.body)
	d.pdf.MultiCell(0, d.look.bodyLine, printable(text), "", "L", false)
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
		d.pdf.SetFont(d.look.face, "B", d.look.field)
		lines := d.pdf.SplitText(value, d.width-label)
		height := 5 * float64(max(1, len(lines)))
		if d.pdf.GetY()+height > d.pageBottom() {
			d.pdf.AddPage()
		}
		x, y := d.pdf.GetX(), d.pdf.GetY()
		d.pdf.MultiCell(label, 5, name, "", "L", false)
		d.pdf.SetXY(x+label, y)
		d.pdf.SetFont(d.look.face, "", d.look.field)
		d.pdf.MultiCell(d.width-label, 5, value, "", "L", false)
		d.pdf.SetY(max(d.pdf.GetY(), y+5))
	}
	d.pdf.Ln(1)
}

// pageBottom is where the text of a page must end.
func (d *Doc) pageBottom() float64 {
	_, height := d.pdf.GetPageSize()
	return height - d.bottom
}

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
	headerHeight, lineHeight := d.look.tableHeader, d.look.tableLine
	drawHeader := func() {
		d.pdf.SetFont(d.look.face, "B", d.look.table)
		d.pdf.SetFillColor(232, 236, 242)
		for i, name := range header {
			d.pdf.CellFormat(columns[i], headerHeight, printable(name), "1", 0, "L", d.look.tinted, 0, "")
		}
		d.pdf.Ln(-1)
		d.pdf.SetFont(d.look.face, "", d.look.table)
	}
	// start draws the header where rows of this height begin: on a new page when they would not fit under it here.
	start := func(height float64) {
		if d.pdf.GetY()+headerHeight+height > d.pageBottom() {
			d.pdf.AddPage()
		}
		drawHeader()
	}
	// The most lines a row may have: as many as fit on a page under the header.
	room := max(1, int((d.pageBottom()-d.top-headerHeight)/lineHeight))
	d.pdf.SetFont(d.look.face, "", d.look.table)
	if len(rows) == 0 {
		start(headerHeight)
		d.pdf.CellFormat(d.width, headerHeight, "Нет записей", "1", 1, "L", false, 0, "")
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
		if n == 0 || d.pdf.GetY()+height > d.pageBottom() {
			start(height)
		}
		// The row fits where it starts: nothing may turn the page in its middle.
		d.pdf.SetAutoPageBreak(false, d.bottom)
		x, y := d.pdf.GetX(), d.pdf.GetY()
		for i, width := range columns {
			d.pdf.Rect(x, y, width, height, "D")
			for line, text := range cells[i] {
				d.pdf.SetXY(x+1, y+float64(line)*lineHeight)
				d.pdf.CellFormat(width-2, lineHeight, text, "", 0, "L", false, 0, "")
			}
			x += width
		}
		d.pdf.SetAutoPageBreak(true, d.bottom)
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
