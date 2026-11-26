package pdfdoc

import (
	"os"
	"testing"
)

// TestWriteSample writes a document for a person to look at when DLP_PDF_SAMPLE names a file.
func TestWriteSample(t *testing.T) {
	path := os.Getenv("DLP_PDF_SAMPLE")
	if path == "" {
		t.Skip("DLP_PDF_SAMPLE not set")
	}
	doc := paper("СВЕДЕНИЯ № DLP-С-2026/000001 от «26» ноября 2026 г.", "о нарушении безопасности персональных данных", false)
	doc.Fields([][2]string{{"Организация (оператор)", "Казахский университет технологии и бизнеса"}, {"Описание", "Ведомость с ИИН скопирована на флешку. Қазақша мәтін: әғқңөұүһі"}})
	doc.Heading("1. Что произошло")
	doc.Table([]string{"Категория", "Значений"}, []float64{3, 1}, [][]string{{"ИИН РК", "14"}, {"Номер телефона РК", "4"}})
	data, err := doc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
