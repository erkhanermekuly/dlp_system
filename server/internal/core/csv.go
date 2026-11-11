package core

import (
	"bytes"
	"encoding/csv"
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
