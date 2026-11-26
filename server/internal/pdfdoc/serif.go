package pdfdoc

import (
	_ "embed"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"

	"github.com/go-pdf/fpdf"
)

// Official documents are set in Times New Roman. The font belongs to Microsoft and is not carried by the server: it is
// taken from the computer the server runs on — the folder DLP_FONT_DIR names, the fonts of Windows, the Microsoft core
// fonts of a Linux distribution. Where there is none, Tinos is used (Apache License 2.0, embedded): its letters are as
// wide as those of Times New Roman, so a document has the same lines and pages in both.

//go:embed fonts/Tinos-Regular.ttf
var tinosRegular []byte

//go:embed fonts/Tinos-Bold.ttf
var tinosBold []byte

type face struct {
	family, name  string // the name inside the document; the name a person knows
	regular, bold []byte
}

// The largest font file that is read: the faces of Times New Roman are a little over a megabyte.
const maxFontBytes = 16 << 20

// timesFiles are the regular and the bold face as Windows and the Linux packages name them.
var timesFiles = [][2]string{{"times.ttf", "timesbd.ttf"}, {"Times_New_Roman.ttf", "Times_New_Roman_Bold.ttf"}, {"Times New Roman.ttf", "Times New Roman Bold.ttf"}}

func fontFolders() []string {
	folders := []string{}
	if named := strings.TrimSpace(os.Getenv("DLP_FONT_DIR")); named != "" {
		folders = append(folders, named)
	}
	if runtime.GOOS == "windows" {
		for _, variable := range []string{"WINDIR", "SystemRoot"} {
			if root := os.Getenv(variable); root != "" {
				folders = append(folders, filepath.Join(root, "Fonts"))
			}
		}
		return folders
	}
	return append(folders, "/usr/share/fonts/truetype/msttcorefonts", "/usr/share/fonts/truetype/msttcore", "/usr/share/fonts/msttcore",
		"/usr/share/fonts/msttcorefonts", "/usr/share/fonts/TTF", "/usr/local/share/fonts")
}

// readFont reads a font file of a folder whatever the case of its name; nil when it is not there or is no TrueType file.
func readFont(folder, name string) []byte {
	entries, err := os.ReadDir(folder)
	if err != nil {
		return nil
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.EqualFold(entry.Name(), name) {
			continue
		}
		info, err := entry.Info()
		if err != nil || info.Size() > maxFontBytes {
			return nil
		}
		data, err := os.ReadFile(filepath.Join(folder, entry.Name()))
		if err != nil || len(data) < 12 || string(data[:4]) != "\x00\x01\x00\x00" {
			return nil
		}
		return data
	}
	return nil
}

// usable tells whether a document can be written with the two faces: a damaged file must not take the acts down.
func usable(regular, bold []byte) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	pdf := fpdf.New("P", "mm", "A4", "")
	pdf.AddUTF8FontFromBytes("probe", "", regular)
	pdf.AddUTF8FontFromBytes("probe", "B", bold)
	pdf.AddPage()
	pdf.SetFont("probe", "", 12)
	pdf.CellFormat(0, 6, "Акт Әкт №", "", 1, "L", false, 0, "")
	pdf.SetFont("probe", "B", 12)
	pdf.CellFormat(0, 6, "Акт Әкт №", "", 1, "L", false, 0, "")
	return pdf.Error() == nil
}

var serif = sync.OnceValue(func() face {
	for _, folder := range fontFolders() {
		for _, files := range timesFiles {
			regular, bold := readFont(folder, files[0]), readFont(folder, files[1])
			if regular != nil && bold != nil && usable(regular, bold) {
				return face{family: "TimesNewRoman", name: "Times New Roman", regular: regular, bold: bold}
			}
		}
	}
	slog.Warn("Times New Roman is not on this server: official documents are set in Tinos, which has the same letter widths; name a folder with times.ttf and timesbd.ttf in DLP_FONT_DIR")
	return face{family: "Tinos", name: "Tinos", regular: tinosRegular, bold: tinosBold}
})

// SerifName is the font official documents are set in on this server: «Times New Roman», or «Tinos» where the server
// has no Times New Roman.
func SerifName() string { return serif().name }
