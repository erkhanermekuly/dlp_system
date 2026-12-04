// Package pdfdoc writes the documents of the system (ТЗ UI-05): the act about an incident, the reports, the extracts
// of the journals, the lists, the information for notifying the authorised body of a breach of personal data. Every
// one of them is an official document of the organisation, black on white: its head names who issues it, its title
// carries the registration number and the date, its tables are ruled, it ends with the lines for the signatures and
// every page says which page of how many it is. The text is set in Times New Roman (see serif.go).
package pdfdoc

import (
	"bytes"
	"fmt"
	"strings"
	"unicode"

	"github.com/go-pdf/fpdf"
)

// Doc is a document being written: A4, upright unless Landscape was asked for.
type Doc struct {
	pdf   *fpdf.Fpdf
	width float64 // of the text area, mm
	look  look
	// The top and the bottom margin, mm: where text starts on a page and where it must end.
	top, bottom float64
}

// look is how a document is set: its font, the sizes of its parts (points) and the heights of their lines (mm).
type look struct {
	face                          string
	body, table, note             float64
	bodyLine, tableLine, noteLine float64
}

// printable is a text as the fonts can set it. fpdf keeps the widths of a font in a table of the 65 536 characters of
// the Basic Multilingual Plane and indexes it with every character it measures or embeds, so one character beyond it
// (an emoji in a resolution, a rare ideograph) crashed the whole document; it is printed as the replacement character
// U+FFFD. A carriage return is dropped, as MultiCell always did.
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

// Official is the head of an official document: the code of its form, who issues it, its title with the number and
// the date, what it is about, what it covers, and the place.
type Official struct {
	Form         string   // «Форма ДЦРИТ-Ф-16», in the upper right corner
	Organization string   // «Казахский университет технологии и бизнеса»
	Unit         string   // «Служба информационной безопасности»
	Title        string   // «АКТ № DLP-А-2026/000001 от «25» ноября 2026 г.»
	Subject      string   // «рассмотрения события DLP-системы»
	Lines        []string // under the subject, not bold: the period, the selection of records
	City         string   // «г. Астана»
	Footer       string   // at the bottom of every page, before «стр. N из M»
	Size         float64  // of the text, points; 14 when not given
	TableSize    float64  // of the tables, points; 0.65 of the text and not less than 9 when not given
	Landscape    bool     // a journal of many columns lies on its side
}

// The margins of an official document, mm: a wider one for the binding — the left edge of an upright sheet, the top
// edge of one that lies on its side.
const (
	officialLeft   = 25.0
	officialRight  = 15.0
	officialTop    = 20.0
	officialBottom = 22.0
	sidewaysLeft   = 20.0
	sidewaysTop    = 25.0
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
	if o.TableSize <= 0 {
		o.TableSize = max(9, o.Size*0.65)
	}
	small := max(9, o.Size*0.6)
	orientation, left, top := "P", officialLeft, officialTop
	if o.Landscape {
		orientation, left, top = "L", sidewaysLeft, sidewaysTop
	}
	pdf := fpdf.New(orientation, "mm", "A4", "")
	pdf.SetCompression(true)
	pdf.AddUTF8FontFromBytes(font.family, "", font.regular)
	pdf.AddUTF8FontFromBytes(font.family, "B", font.bold)
	pdf.SetMargins(left, top, officialRight)
	pdf.SetAutoPageBreak(true, officialBottom)
	pdf.SetTitle(printable(strings.TrimSpace(o.Title+" "+o.Subject)), true)
	pdf.SetCreator("University DLP", true)
	pdf.SetSubject(printable(o.Footer), true)
	pdf.SetDrawColor(0, 0, 0)
	pdf.SetLineWidth(0.25)
	pdf.AliasNbPages("{nb}")
	pageWidth, _ := pdf.GetPageSize()
	d := &Doc{pdf: pdf, width: pageWidth - left - officialRight, top: top, bottom: officialBottom, look: look{face: font.family,
		body: o.Size, table: o.TableSize, note: small, bodyLine: lineOf(o.Size), tableLine: lineOf(o.TableSize), noteLine: lineOf(small)}}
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
	if o.Subject != "" {
		d.centred(o.Subject, true)
	}
	for _, text := range o.Lines {
		if strings.TrimSpace(text) != "" {
			d.centred(text, false)
		}
	}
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

// Note is small text at the end of a document: what it does not contain, how it was made.
func (d *Doc) Note(text string) {
	d.pdf.SetFont(d.look.face, "", d.look.note)
	d.pdf.MultiCell(0, d.look.noteLine, printable(text), "", "L", false)
	d.pdf.Ln(1)
}

// Form is the table of a form: a number, what is asked and the answer in every row, all in the size of the text. A
// row is never split between pages: one that does not fit starts the next page, under the header again. An answer may
// have several paragraphs (line breaks); an empty one leaves the cell to be filled in by hand. A form whose first
// header is empty has no column of numbers.
func (d *Doc) Form(header [3]string, rows [][2]string) {
	const pad = 1.6
	line := d.look.bodyLine
	number := max(11, d.pdf.GetStringWidth("00")+2*pad+3)
	if header[0] == "" {
		number = 0
	}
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
			if columns[i] == 0 {
				continue
			}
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
			if width == 0 {
				continue
			}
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

// Text is a paragraph in the size of the text, set to the left («L»), to the right («R»), in the middle («C») or to
// both edges («J»), bold when asked.
func (d *Doc) Text(text, align string, bold bool) {
	style := ""
	if bold {
		style = "B"
	}
	d.pdf.SetFont(d.look.face, style, d.look.body)
	d.pdf.MultiCell(0, d.look.bodyLine, printable(text), "", align, false)
}

// Sides is a line with a text at each edge: the place on the left, the date on the right.
func (d *Doc) Sides(left, right string) {
	d.pdf.SetFont(d.look.face, "", d.look.body)
	d.pdf.CellFormat(d.width/2, d.look.bodyLine, printable(left), "", 0, "L", false, 0, "")
	d.pdf.CellFormat(d.width/2, d.look.bodyLine, printable(right), "", 1, "R", false, 0, "")
}

// Blanks are ruled lines left empty, to be written on by hand.
func (d *Doc) Blanks(lines int) {
	height := d.look.bodyLine * 1.3
	for i := 0; i < lines; i++ {
		if d.pdf.GetY()+height > d.pageBottom() {
			d.pdf.AddPage()
		}
		d.pdf.CellFormat(d.width, height, "", "B", 1, "L", false, 0, "")
	}
	d.pdf.Ln(d.look.bodyLine / 3)
}

// Check is a line with a box to tick before it. The line stays on one page.
func (d *Doc) Check(text string) {
	const gap = 2.5
	line := d.look.bodyLine
	side := line * 0.62
	d.pdf.SetFont(d.look.face, "", d.look.body)
	lines := d.wrap(printable(text), d.width-side-gap)
	if d.pdf.GetY()+float64(len(lines))*line > d.pageBottom() {
		d.pdf.AddPage()
	}
	x, y := d.pdf.GetX(), d.pdf.GetY()
	d.pdf.Rect(x, y+(line-side)/2, side, side, "D")
	for at, row := range lines {
		d.pdf.SetXY(x+side+gap, y+float64(at)*line)
		d.pdf.CellFormat(d.width-side-gap, line, row, "", 0, "L", false, 0, "")
	}
	d.pdf.SetXY(x, y+float64(len(lines))*line+line/5)
}

// Space leaves a part of a line of text empty.
func (d *Doc) Space(lines float64) { d.pdf.Ln(d.look.bodyLine * lines) }

// NewPage ends the page.
func (d *Doc) NewPage() { d.pdf.AddPage() }

// Page is the number of the page being written.
func (d *Doc) Page() int { return d.pdf.PageNo() }

// Heading is the heading of a section: «2. Инциденты по уровню критичности». It is not left alone at the foot of a
// page: what follows it needs room for a few lines.
func (d *Doc) Heading(text string) {
	if d.pdf.GetY()+d.look.bodyLine*1.5+4*d.look.tableLine > d.pageBottom() {
		d.pdf.AddPage()
	} else {
		d.pdf.Ln(d.look.bodyLine / 2)
	}
	d.pdf.SetFont(d.look.face, "B", d.look.body)
	d.pdf.MultiCell(0, d.look.bodyLine, printable(text), "", "L", false)
	d.pdf.Ln(d.look.bodyLine / 4)
}

// Paragraph is plain text, wrapped.
func (d *Doc) Paragraph(text string) {
	d.pdf.SetFont(d.look.face, "", d.look.body)
	d.pdf.MultiCell(0, d.look.bodyLine, printable(text), "", "L", false)
	d.pdf.Ln(d.look.bodyLine / 4)
}

// Closing is the room the end of a document takes, mm: so many lines of text, so many lines for signatures, and the
// note under them. KeepTogether with it keeps the signatures on the page of the text they sign.
func (d *Doc) Closing(lines float64, signers int) float64 {
	return lines*d.look.bodyLine + float64(signers)*(2.4*d.look.bodyLine+d.look.noteLine+2) + 5*d.look.noteLine
}

// KeepTogether starts a new page unless this much room is left on the page, mm.
func (d *Doc) KeepTogether(height float64) {
	if d.pdf.GetY()+height > d.pageBottom() {
		d.pdf.AddPage()
	}
}

// Fields is a list of «name: value» lines with the names in a column. A value may have several lines; an empty one is
// a dash. A pair stays on one page.
func (d *Doc) Fields(pairs [][2]string) {
	label, gap, line := d.width*0.44, 3.0, d.look.bodyLine
	room := max(1, int((d.pageBottom()-d.top)/line))
	for _, pair := range pairs {
		name, value := printable(pair[0]), printable(pair[1])
		if strings.TrimSpace(value) == "" {
			value = "—"
		}
		d.pdf.SetFont(d.look.face, "", d.look.body)
		names := d.wrap(name, label)
		values := d.wrap(value, d.width-label-gap)
		count := max(len(names), len(values))
		available := int((d.pageBottom() - d.pdf.GetY()) / line)
		if available < 1 || (count <= room && count > available) {
			d.pdf.AddPage()
			available = room
		}
		for start := 0; start < count; {
			end := min(count, start+available)
			x, y := d.pdf.GetX(), d.pdf.GetY()
			labels, labelStart := names, start
			if start > 0 && start >= len(names) {
				labels, labelStart = d.wrap(name+" (продолжение)", label), 0
			}
			d.pdf.SetAutoPageBreak(false, d.bottom)
			for at := start; at < end; at++ {
				row := y + float64(at-start)*line
				if index := labelStart + at - start; index < len(labels) {
					d.pdf.SetXY(x, row)
					d.pdf.CellFormat(label, line, labels[index], "", 0, "L", false, 0, "")
				}
				if at < len(values) {
					d.pdf.SetXY(x+label+gap, row)
					d.pdf.CellFormat(d.width-label-gap, line, values[at], "", 0, "L", false, 0, "")
				}
			}
			d.pdf.SetAutoPageBreak(true, d.bottom)
			d.pdf.SetXY(x, y+float64(end-start)*line+line/5)
			start = end
			if start < count {
				d.pdf.AddPage()
				available = room
			}
		}
	}
	d.pdf.Ln(line / 4)
}

// wrap breaks a text into the lines of a width, at its spaces; a line break of the text starts a new line. A word
// wider than a whole line is broken after a hyphen, a slash, a dot, an underscore or «@» when one of them is in the
// part that fits, and where the line ends otherwise. The font of the text must be set.
func (d *Doc) wrap(text string, width float64) []string {
	lines := []string{}
	for _, paragraph := range strings.Split(text, "\n") {
		line, any := "", false
		for _, word := range strings.Fields(paragraph) {
			for word != "" {
				candidate := word
				if line != "" {
					candidate = line + " " + word
				}
				if d.pdf.GetStringWidth(candidate) <= width {
					line, word = candidate, ""
					break
				}
				if line != "" {
					// The word goes to the next line.
					lines, line, any = append(lines, line), "", true
					continue
				}
				head, rest := d.split(word, width)
				lines, any, word = append(lines, head), true, rest
			}
		}
		if line != "" || !any {
			lines = append(lines, line)
		}
	}
	return lines
}

// split takes from a word what fits a line of this width, and gives the rest.
func (d *Doc) split(word string, width float64) (head, rest string) {
	runes := []rune(word)
	fits := 1
	for fits < len(runes) && d.pdf.GetStringWidth(string(runes[:fits+1])) <= width {
		fits++
	}
	if fits == len(runes) {
		return word, ""
	}
	for at := fits; at > 1; at-- {
		if strings.ContainsRune("-/._@\\:", runes[at-1]) {
			fits = at
			break
		}
	}
	return string(runes[:fits]), string(runes[fits:])
}

// pageBottom is where the text of a page must end.
func (d *Doc) pageBottom() float64 {
	_, height := d.pdf.GetPageSize()
	return height - d.bottom
}

// figures tells whether a text is a number, a date or a moment: such cells stand in the middle of their column.
func figures(text string) bool {
	if text == "" {
		return true
	}
	for _, r := range text {
		if !unicode.IsDigit(r) && !strings.ContainsRune(" .,:%—-+/", r) {
			return false
		}
	}
	return true
}

// Table writes ruled rows under a header; widths are shares of the text width (they need not add up to one). The
// header is bold, in the middle of its cells, and takes as many lines as its longest name needs. A column of numbers,
// dates or moments stands in the middle, a column of words to the left. Rows that fit on one page stay together.
// Longer rows continue under the repeated header, with their first cell repeated if it fits on a single line.
func (d *Doc) Table(header []string, widths []float64, rows [][]string) {
	const pad = 1.0 // between a rule and the text, mm
	total := 0.0
	for _, w := range widths {
		total += w
	}
	columns := make([]float64, len(widths))
	for i, w := range widths {
		columns[i] = d.width * w / total
	}
	line := d.look.tableLine
	d.pdf.SetFont(d.look.face, "B", d.look.table)
	heads := make([][]string, len(columns))
	headLines := 1
	for i := range columns {
		name := ""
		if i < len(header) {
			name = printable(header[i])
		}
		heads[i] = d.wrap(name, columns[i]-2*pad)
		headLines = max(headLines, len(heads[i]))
	}
	headerHeight := float64(headLines)*line + 2*pad
	left, _, _, _ := d.pdf.GetMargins()
	drawHeader := func() {
		d.pdf.SetFont(d.look.face, "B", d.look.table)
		x, y := left, d.pdf.GetY()
		for i, width := range columns {
			d.pdf.Rect(x, y, width, headerHeight, "D")
			first := y + (headerHeight-float64(len(heads[i]))*line)/2
			for at, text := range heads[i] {
				d.pdf.SetXY(x+pad, first+float64(at)*line)
				d.pdf.CellFormat(width-2*pad, line, text, "", 0, "C", false, 0, "")
			}
			x += width
		}
		d.pdf.SetXY(left, y+headerHeight)
		d.pdf.SetFont(d.look.face, "", d.look.table)
	}
	// start draws the header where rows of this height begin: on a new page when they would not fit under it here.
	start := func(height float64) {
		if d.pdf.GetY()+headerHeight+height > d.pageBottom() {
			d.pdf.AddPage()
		}
		drawHeader()
	}
	// The most lines that fit on a page under the header.
	room := max(1, int((d.pageBottom()-d.top-headerHeight-2*pad)/line))
	d.pdf.SetFont(d.look.face, "", d.look.table)
	if len(rows) == 0 {
		start(line + 2*pad)
		d.pdf.CellFormat(d.width, line+2*pad, "Записей нет", "1", 1, "C", false, 0, "")
		d.pdf.Ln(line / 2)
		return
	}
	// A column of figures stands in the middle.
	centre := make([]bool, len(columns))
	for i := range columns {
		centre[i] = true
		for _, row := range rows {
			if i < len(row) && !figures(row[i]) {
				centre[i] = false
				break
			}
		}
	}
	for n, row := range rows {
		// The lines are measured once and drawn as measured, so the row is exactly as tall as the space kept for it.
		cells := make([][]string, len(columns))
		lines := 1
		for i := range columns {
			cell := ""
			if i < len(row) {
				cell = printable(row[i])
			}
			cells[i] = d.wrap(cell, columns[i]-2*pad)
			lines = max(lines, len(cells[i]))
		}
		for first := 0; first < lines; {
			end := min(first+room, lines)
			height := float64(end-first)*line + 2*pad
			if first > 0 {
				d.pdf.AddPage()
				drawHeader()
			} else if n == 0 || d.pdf.GetY()+height > d.pageBottom() {
				start(height)
			}
			d.pdf.SetAutoPageBreak(false, d.bottom)
			x, y := left, d.pdf.GetY()
			for i, width := range columns {
				d.pdf.Rect(x, y, width, height, "D")
				align := "L"
				if centre[i] {
					align = "C"
				}
				cell := cells[i][min(first, len(cells[i])):min(end, len(cells[i]))]
				if first > 0 && i == 0 && len(cells[i]) == 1 {
					cell = cells[i]
				}
				for at, text := range cell {
					d.pdf.SetXY(x+pad, y+pad+float64(at)*line)
					d.pdf.CellFormat(width-2*pad, line, text, "", 0, align, false, 0, "")
				}
				x += width
			}
			d.pdf.SetAutoPageBreak(true, d.bottom)
			d.pdf.SetXY(left, y+height)
			first = end
		}
	}
	d.pdf.Ln(line / 2)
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
