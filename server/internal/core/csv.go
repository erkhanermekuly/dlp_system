package core

import (
	"bytes"
	"encoding/csv"
	"fmt"
	"strconv"
	"strings"
)

// CSV builds a download in the form spreadsheet programs open correctly: UTF-8 with a byte order mark,
// and a value that would be read as a formula is turned into text.
func CSV(name string, header []string, rows [][]string) *Response {
	var buffer bytes.Buffer
	buffer.Write([]byte{0xEF, 0xBB, 0xBF})
	writer := csv.NewWriter(&buffer)
	writer.UseCRLF = true
	_ = writer.Write(header)
	for _, row := range rows {
		safe := make([]string, len(row))
		for i, value := range row {
			if trimmed := strings.TrimLeft(value, " \t\r\n\v\f"); trimmed != "" && strings.ContainsRune("=+-@\t\r", rune(trimmed[0])) {
				value = "'" + value
			}
			safe[i] = value
		}
		_ = writer.Write(safe)
	}
	writer.Flush()
	return File(name, "text/csv; charset=utf-8", buffer.Bytes())
}

// ExportCut is the note that ends an export of the newest rows when more rows matched than it holds; "" when it holds
// all of them. An export is built whole in memory inside the request transaction, so it keeps a fixed number of rows
// rather than the whole table, but the cut is never silent.
func ExportCut(held int, total int64) string {
	if int64(held) >= total {
		return ""
	}
	return fmt.Sprintf("В выгрузку вошли %d самых новых строк из %d подходящих. Чтобы получить остальные, сузьте период или уточните условия отбора.", held, total)
}

// ExportRows is the subtitle of an exported document: how many rows it holds, and out of how many when it was cut.
func ExportRows(held int, total int64) string {
	if int64(held) >= total {
		return "строк: " + strconv.Itoa(held)
	}
	return fmt.Sprintf("строк: %d из %d", held, total)
}

// CutCSV is CSV of an export that holds at most a fixed number of the newest rows out of total matching ones: when
// rows were left out, its last line says how many of how many it holds (ExportCut). The X-Total-Count header carries
// the total either way, for a program that reads the file.
func CutCSV(name string, header []string, rows [][]string, total int64) *Response {
	held := len(rows)
	total = max(total, int64(held))
	if note := ExportCut(held, total); note != "" {
		rows = append(rows[:held:held], []string{note})
	}
	answer := CSV(name, header, rows)
	answer.Headers["X-Total-Count"] = strconv.FormatInt(total, 10)
	return answer
}
