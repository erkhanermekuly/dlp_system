package core

import (
	"fmt"
	"strings"
	"testing"
)

// The reference text and key of the cross-check: agent-windows/ContentSets.cs checks the very same numbers.
const sampleReference = "Положение о защите персональных данных обучающихся и работников университета. " +
	"Настоящее положение определяет порядок обработки, хранения и передачи персональных данных. " +
	"Доступ к персональным данным имеют только работники, которым он необходим для исполнения обязанностей. " +
	"Білім алушылар мен қызметкерлердің дербес деректерін қорғау туралы ереже. " +
	"Персональные данные не передаются третьим лицам без письменного согласия субъекта, кроме случаев, установленных законом. " +
	"Ответственность за нарушение порядка обработки несут руководители структурных подразделений."

func sampleKey() []byte {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 1)
	}
	return key
}

func TestShinglesAndShare(t *testing.T) {
	reference := Shingles(sampleReference)
	if len(reference) < 8 {
		t.Fatalf("too few shingles: %d", len(reference))
	}
	found := map[uint64]bool{}
	for _, h := range Shingles("Сопроводительное письмо. " + sampleReference + " С уважением, отдел кадров.") {
		found[h] = true
	}
	if share := Share(reference, found); share != 100 {
		t.Fatalf("a full copy gave %d %%", share)
	}
	// Half of the text, in other case and with other punctuation, is half of the document.
	words := strings.Fields(sampleReference)
	half := map[uint64]bool{}
	for _, h := range Shingles(strings.ToUpper(strings.Join(words[:len(words)/2], " ; "))) {
		half[h] = true
	}
	if share := Share(reference, half); share < 30 || share > 70 {
		t.Fatalf("half of the document gave %d %%", share)
	}
	if share := Share(reference, map[uint64]bool{}); share != 0 {
		t.Fatal("an empty text matched")
	}
	// The numbers the agent checks too.
	if got := fmt.Sprintf("%d:%016x:%016x", len(reference), reference[0], reference[len(reference)-1]); got != crossShingles {
		t.Fatalf("cross-check of shingles changed: %s", got)
	}
}

func TestExactData(t *testing.T) {
	key := sampleKey()
	if got := fmt.Sprintf("%016x", EDMHash(key, "iin", EDMNormalize("iin", "9005 1530 0018"))); got != crossIIN {
		t.Fatalf("cross-check of the keyed hash changed: %s", got)
	}
	if EDMNormalize("text", "  Иванов   Пётр ") != "иванов петр" || EDMNormalize("phone", "+7 (701) 123-45-67") != "7011234567" || EDMNormalize("iin", "12345") != "" {
		t.Fatal("normalisation")
	}
	// Two rows: one found by IIN and surname together, the other only by its surname (not enough with two fields).
	row := func(values ...[2]string) []uint64 {
		out := []uint64{}
		for _, v := range values {
			if v[1] == "" {
				out = append(out, 0)
				continue
			}
			out = append(out, EDMHash(key, v[0], EDMNormalize(v[0], v[1])))
		}
		return out
	}
	hashes := append(row([2]string{"iin", "900515300018"}, [2]string{"text", "Иванов"}, [2]string{"phone", "+77011234567"}),
		row([2]string{"iin", "880101400025"}, [2]string{"text", "Петрова"}, [2]string{"phone", ""})...)
	set := ActiveContentSet{ID: "x", Kind: "edm", Hashes: hashes, Columns: 3, MinimumFields: 2}
	text := "Список: Иванов, ИИН 900515300018, тел. 8 701 123 45 67. Петрова — без номера."
	if rows := EDMRows(set, EDMCandidates(key, text)); rows != 1 {
		t.Fatalf("rows found: %d", rows)
	}
	set.MinimumFields = 1
	if rows := EDMRows(set, EDMCandidates(key, text)); rows != 2 {
		t.Fatalf("rows found with one field: %d", rows)
	}
	matched := MatchContentSets(text, key, []ActiveContentSet{set})
	if len(matched) != 1 || matched[0]["id"] != EDMPrefix+"x" || matched[0]["count"] != float64(2) {
		t.Fatalf("classification: %v", matched)
	}
	// The rule reads the rows among the classifications.
	rule := PolicyConfig{Channel: "file", Condition: "edm", Value: "x", MinimumMatches: 2, InspectContent: true, Location: "any"}
	if Evaluate(&rule, "file.inspected", M{"classifications": []any{M{"id": "edm:x", "count": float64(2)}}}, false)["matched"] != true ||
		Evaluate(&rule, "file.inspected", M{"classifications": []any{M{"id": "edm:x", "count": float64(1)}}}, false)["matched"] == true {
		t.Fatal("the rule on rows of an export")
	}
}

const (
	crossShingles = "19:05bef2127f12a4cc:ff078ef847e2520c"
	crossIIN      = "b30ab4b6129a2a08"
)
