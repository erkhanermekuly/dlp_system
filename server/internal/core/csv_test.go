package core

import (
	"bytes"
	"encoding/csv"
	"reflect"
	"testing"
)

func records(t *testing.T, answer *Response) [][]string {
	t.Helper()
	reader := csv.NewReader(bytes.NewReader(bytes.TrimPrefix(answer.Raw, []byte{0xEF, 0xBB, 0xBF})))
	reader.FieldsPerRecord = -1
	out, err := reader.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// An export cut to its newest rows says so in its last line and sends the total; one that holds every row does neither.
func TestCutCSV(t *testing.T) {
	header := []string{"ID", "Значение"}
	rows := [][]string{{"1", "=SUM(A1)"}, {"2", "текст"}}
	cut := CutCSV("events.csv", header, rows[:2:2], 5)
	want := [][]string{header, {"1", "'=SUM(A1)"}, {"2", "текст"}, {ExportCut(2, 5)}}
	if got := records(t, cut); !reflect.DeepEqual(got, want) || cut.Headers["X-Total-Count"] != "5" {
		t.Fatalf("cut export: %q %v", got, cut.Headers)
	}
	whole := CutCSV("events.csv", header, rows, 2)
	if got := records(t, whole); len(got) != 3 || whole.Headers["X-Total-Count"] != "2" || ExportCut(2, 2) != "" {
		t.Fatalf("whole export: %q %v", got, whole.Headers)
	}
	if ExportRows(2, 5) != "строк: 2 из 5" || ExportRows(2, 2) != "строк: 2" {
		t.Fatalf("subtitles: %q, %q", ExportRows(2, 5), ExportRows(2, 2))
	}
}
