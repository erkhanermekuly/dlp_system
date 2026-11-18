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

// New starts a document with a title line and the moment it was made.
func New(title, subtitle string, landscape bool) *Doc {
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

// Heading is a section heading.
func (d *Doc) Heading(text string) {
	d.pdf.Ln(2)
	d.pdf.SetFont("Roboto", "B", 11)
	d.pdf.MultiCell(0, 6, text, "", "L", false)
	d.pdf.Ln(1)
}

// Paragraph is plain text, wrapped.
func (d *Doc) Paragraph(text string) {
	d.pdf.SetFont("Roboto", "", 9.5)
	d.pdf.MultiCell(0, 5, text, "", "L", false)
	d.pdf.Ln(1)
}

// Fields is a list of «name: value» lines with the names in a column.
func (d *Doc) Fields(pairs [][2]string) {
	label := d.width * 0.32
	for _, pair := range pairs {
		value := pair[1]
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
		d.pdf.MultiCell(label, 5, pair[0], "", "L", false)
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

// Table writes rows under a header; widths are shares of the text width (they need not add up to one).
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
			d.pdf.CellFormat(columns[i], 6, name, "1", 0, "L", true, 0, "")
		}
		d.pdf.Ln(-1)
	}
	drawHeader()
	d.pdf.SetFont("Roboto", "", 8)
	if len(rows) == 0 {
		d.pdf.CellFormat(d.width, 6, "Нет записей", "1", 1, "L", false, 0, "")
		return
	}
	for _, row := range rows {
		height := 4.5
		for i := range columns {
			cell := ""
			if i < len(row) {
				cell = row[i]
			}
			if n := len(d.pdf.SplitText(cell, columns[i]-2)); float64(n)*4.5 > height {
				height = float64(n) * 4.5
			}
		}
		if d.pdf.GetY()+height > pageBottom(d.pdf) {
			d.pdf.AddPage()
			drawHeader()
			d.pdf.SetFont("Roboto", "", 8)
		}
		x, y := d.pdf.GetX(), d.pdf.GetY()
		for i := range columns {
			cell := ""
			if i < len(row) {
				cell = row[i]
			}
			d.pdf.Rect(x, y, columns[i], height, "D")
			d.pdf.SetXY(x+1, y)
			d.pdf.MultiCell(columns[i]-2, 4.5, cell, "", "L", false)
			x += columns[i]
			d.pdf.SetXY(x, y)
		}
		d.pdf.SetXY(margin, y+height)
	}
	d.pdf.Ln(2)
}

// Bytes finishes the document.
func (d *Doc) Bytes() ([]byte, error) {
	var out bytes.Buffer
	if err := d.pdf.Output(&out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}
