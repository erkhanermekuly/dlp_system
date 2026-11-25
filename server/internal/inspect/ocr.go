package inspect

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
	"unicode"
)

// ocrEngine reads text on pictures. Nothing leaves the computer: a reader is a program run as a child of the
// worker, with the picture on its input and the text on its output. There are two readers:
//
//  1. Tesseract (Apache License 2.0), when it is installed: Kazakh, Russian and English (tesseract-ocr-kaz, -rus,
//     -eng), so «Жеке куәлік» and «Құпия» are read with their own letters.
//  2. A second reader named by DLP_OCR_EXTRA: on a computer with the agent it is the agent itself, reading with
//     the OCR built into Windows — surer of Russian print and of digits than Tesseract, which now and then drops
//     digits of a long number, but without the Kazakh letters.
//
// With both, the texts are merged as the Windows agent merged them (agent-windows/ImageText.cs); with one, that one
// reads. The server has no second reader: DLP_OCR_EXTRA is not among the variables its worker is given.
type ocrEngine struct {
	// program is Tesseract; "" when only the second reader is present.
	program   string
	languages string
	// extra is the second reader, run as «<extra> --ocr-image»; "" when there is none.
	extra string
}

// findOCR finds the readers of this computer; nil when there is none.
func findOCR() *ocrEngine {
	engine := findTesseract()
	extra := findExtraReader()
	if extra == "" {
		return engine
	}
	if engine == nil {
		engine = &ocrEngine{}
	}
	engine.extra = extra
	return engine
}

// findTesseract finds Tesseract: DLP_TESSERACT names the program, otherwise it is looked up on the PATH. The
// languages are those of DLP_OCR_LANGUAGES (default kaz+rus+eng) that are installed.
func findTesseract() *ocrEngine {
	program := os.Getenv("DLP_TESSERACT")
	if program == "" {
		program, _ = exec.LookPath("tesseract")
	}
	if program == "" || strings.EqualFold(program, "off") {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	command := exec.CommandContext(ctx, program, "--list-langs")
	command.Env = ocrEnvironment()
	listing, err := command.Output()
	if err != nil {
		return nil
	}
	installed := map[string]bool{}
	for _, line := range strings.Split(string(listing), "\n") {
		installed[strings.TrimSpace(line)] = true
	}
	wanted := os.Getenv("DLP_OCR_LANGUAGES")
	if wanted == "" {
		wanted = "kaz+rus+eng"
	}
	var languages []string
	for _, language := range strings.Split(wanted, "+") {
		if language = strings.TrimSpace(language); language != "" && installed[language] {
			languages = append(languages, language)
		}
	}
	if len(languages) == 0 {
		return nil
	}
	return &ocrEngine{program: program, languages: strings.Join(languages, "+")}
}

// findExtraReader gives the program of the second reader: DLP_OCR_EXTRA, when it names a program that is there.
func findExtraReader() string {
	named := os.Getenv("DLP_OCR_EXTRA")
	if named == "" || strings.EqualFold(named, "off") {
		return ""
	}
	program, err := exec.LookPath(named)
	if err != nil {
		return ""
	}
	return program
}

func ocrEnvironment() []string {
	environment := []string{"OMP_THREAD_LIMIT=1"}
	for _, name := range []string{"PATH", "TESSDATA_PREFIX", "LD_LIBRARY_PATH", "SYSTEMROOT", "TEMP", "TMP", "LANG"} {
		if value, set := os.LookupEnv(name); set {
			environment = append(environment, name+"="+value)
		}
	}
	return environment
}

// extraEnvironment is what the second reader is given: what a program needs to start, and nothing of the settings
// of the readers themselves.
func extraEnvironment() []string {
	environment := []string{}
	for _, name := range []string{"PATH", "LD_LIBRARY_PATH", "SYSTEMROOT", "WINDIR", "PROGRAMDATA", "TEMP", "TMP", "LANG"} {
		if value, set := os.LookupEnv(name); set {
			environment = append(environment, name+"="+value)
		}
	}
	return environment
}

// OCRLanguages names the languages Tesseract reads text on pictures in, or "" when it is not installed.
func OCRLanguages() string {
	if engine := findTesseract(); engine != nil {
		return engine.languages
	}
	return ""
}

// Digits split by single spaces ("9005 1530 0018") are joined, as the agent does, so that a number printed in one
// piece is found as it would be in text.
var digitGroups = regexp.MustCompile(`([0-9]) ([0-9])`)

func joinDigitGroups(text string) string {
	for {
		joined := digitGroups.ReplaceAllString(text, "$1$2")
		if joined == text {
			return text
		}
		text = joined
	}
}

// A reader now and then takes a digit for a sign that looks like it: «41111111111111]]», «9005153000I8». A number
// that is all digits but for a few such signs is given once more with the digits put back, on a line of its own, so
// that the detectors find the number however the reader misread it. A word, a code with other letters (an IBAN) and
// a short number stay as they are.
var lookAlikes = map[rune]rune{']': '1', '[': '1', '|': '1', 'l': '1', 'I': '1', '!': '1', 'i': '1', 'і': '1', 'І': '1',
	'O': '0', 'o': '0', 'О': '0', 'о': '0', 'З': '3', 'з': '3', 'S': '5', 's': '5', 'б': '6', 'B': '8', 'В': '8', 'Z': '2', 'z': '2', 'g': '9', 'q': '9'}

func mendDigits(text string) string {
	var mended []string
	for _, word := range strings.Fields(text) {
		word = strings.Trim(word, ".,;:")
		digits, alike, other := 0, 0, false
		for _, sign := range word {
			switch _, like := lookAlikes[sign]; {
			case sign >= '0' && sign <= '9':
				digits++
			case like:
				alike++
			default:
				other = true
			}
		}
		// At least eight digits, and at most one sign in four is a look-alike.
		if other || digits < 8 || alike == 0 || alike*3 > digits {
			continue
		}
		mended = append(mended, strings.Map(func(sign rune) rune {
			if digit, like := lookAlikes[sign]; like {
				return digit
			}
			return sign
		}, word))
	}
	if len(mended) == 0 {
		return text
	}
	return text + "\n" + strings.Join(mended, "\n")
}

// read gives the text of one picture, line by line, and whether the picture was read at all: a picture without
// text is read and gives ""; one that no reader could open (a format it does not know, a damaged file) or finish in
// time is not read.
func (o *ocrEngine) read(picture []byte, budget time.Duration) (string, bool) {
	switch {
	case o.extra == "":
		return o.readTesseract(picture, budget)
	case o.program == "":
		return o.readExtra(picture, budget)
	}
	// Both readers work at once: together they take the time of the slower one, not the sum.
	type reading struct {
		text string
		read bool
	}
	second := make(chan reading, 1)
	go func() {
		text, read := o.readExtra(picture, budget)
		second <- reading{text, read}
	}()
	first, read := o.readTesseract(picture, budget)
	other := <-second
	return mergeReadings(first, other.text), read || other.read
}

func (o *ocrEngine) readTesseract(picture []byte, budget time.Duration) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), min(budget, 8*time.Second))
	defer cancel()
	command := exec.CommandContext(ctx, o.program, "stdin", "stdout", "-l", o.languages, "--psm", "3")
	command.Stdin = bytes.NewReader(picture)
	command.Env = ocrEnvironment()
	output, err := command.Output()
	if err != nil {
		return "", false
	}
	return mendDigits(joinDigitGroups(strings.TrimSpace(string(output)))), true
}

// readExtra runs the second reader: «<program> --ocr-image», the picture on its input, the text in UTF-8 on its
// output, exit code 0; another exit code says that the reader could not open the picture.
func (o *ocrEngine) readExtra(picture []byte, budget time.Duration) (string, bool) {
	ctx, cancel := context.WithTimeout(context.Background(), min(budget, 8*time.Second))
	defer cancel()
	command := exec.CommandContext(ctx, o.extra, "--ocr-image")
	command.Stdin = bytes.NewReader(picture)
	command.Env = extraEnvironment()
	output, err := command.Output()
	if err != nil {
		return "", false
	}
	text := strings.ReplaceAll(strings.ToValidUTF8(string(output), ""), "\r\n", "\n")
	return mendDigits(joinDigitGroups(strings.TrimSpace(text))), true
}

// mergeReadings joins what the two readers read of one picture: the text of Tesseract, then those lines of the
// second reader that Tesseract did not read the same way. A line both read alike is kept once, so a word on the
// picture is not counted twice.
func mergeReadings(first, second string) string {
	seen := map[string]bool{}
	for _, line := range strings.Split(first, "\n") {
		seen[lineKey(line)] = true
	}
	parts := []string{}
	if strings.TrimSpace(first) != "" {
		parts = append(parts, first)
	}
	for _, line := range strings.Split(second, "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if key := lineKey(line); !seen[key] {
			seen[key] = true
			parts = append(parts, line)
		}
	}
	return strings.Join(parts, "\n")
}

// lineKey is a line as both readers would agree on it: letters and digits only, in lower case.
func lineKey(line string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			return r
		}
		return -1
	}, strings.ToLower(line))
}
