// dlp-inspect is the content module of the University DLP agent (ТЗ 2.1, 5.2, CI-10): it reads one file with the
// very code that reads documents on the server (internal/inspect) and says what the file holds. The agent runs it
// as a separate short-lived process with capped time and memory and without secrets in its environment; the file
// never leaves the computer.
//
//	dlp-inspect <file>
//
// The answer is one JSON object on standard output (inspect.Result): the status, the reason a file was not read,
// the format told by its bytes, the counts of the classifiers, the kinds of key containers, the text for the rules
// on words. The exit code is 0 for every answer — a file that cannot be read is an answer too — and 2 when the
// program is called wrongly. Nothing is written about the content anywhere else, and nothing is sent anywhere.
//
// The file is read from the disk as the parser of the Windows agent read it (inspect.File): an archive member by
// member and never whole, a text of any size by its beginning, a key container by the beginning of a file of any
// size. The file is opened so that other programs may go on writing, renaming and deleting it.
//
// DLP_INSPECT_BUDGET is the time the reading may take, in seconds: the agent stops the module by force a little
// later, and then nothing would be known of the file. When the budget is out the reader begins no further member
// of an archive; one second later the module answers with what was found by then, whatever the reader is still
// busy with, and says that the file was read in part («time_limit»). Without the variable the times are those of
// the server.
//
// Text on pictures is read by Tesseract (DLP_TESSERACT, TESSDATA_PREFIX, DLP_OCR_LANGUAGES) and by a second reader
// named by DLP_OCR_EXTRA (the agent itself, with the OCR built into Windows); see internal/inspect/ocr.go.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strconv"
	"sync"
	"time"

	"universitydlp/internal/inspect"
)

// grace is how long after its deadline the reader may still be finishing the document it had begun.
const grace = time.Second

// unread is the answer for a file that never reached the parser.
func unread(reason string) inspect.Result {
	return inspect.Result{Status: "not_inspected", Reason: reason, Format: "unknown"}
}

// refused tells a file the agent has no right to read from one that is busy, gone or not a file at all.
func refused(err error) inspect.Result {
	if errors.Is(err, fs.ErrPermission) {
		return unread("access_denied")
	}
	return unread("unreadable")
}

// limits gives the times of the reader: those the agent names in DLP_INSPECT_BUDGET, or those of the server.
// Pictures are read in the first seven eighths of the time, as the parser of the Windows agent read them
// (seven seconds of eight).
func limits() inspect.Limits {
	seconds, err := strconv.ParseFloat(os.Getenv("DLP_INSPECT_BUDGET"), 64)
	if err != nil || seconds <= 0 || seconds > 600 {
		return inspect.ServerLimits
	}
	deadline := time.Duration(seconds * float64(time.Second))
	return inspect.Limits{Deadline: deadline, ReadingTime: deadline * 7 / 8}
}

// read answers for one file on disk. progress is told what is known after every member of an archive.
func read(path string, limits inspect.Limits, progress func(inspect.Result)) (result inspect.Result) {
	// A parser that fails on a hostile file must not leave a trace of the file on the error stream.
	defer func() {
		if recover() != nil {
			result = unread("parser_failed")
		}
	}()
	info, err := os.Stat(path)
	if err != nil {
		return refused(err)
	}
	if !info.Mode().IsRegular() {
		return unread("unreadable")
	}
	file, err := open(path)
	if err != nil {
		return refused(err)
	}
	defer file.Close()
	// The size is asked of the file that was opened: the name may have been given to another file meanwhile.
	if info, err = file.Stat(); err != nil {
		return refused(err)
	}
	result, err = inspect.File(file, info.Size(), limits, progress)
	if err != nil {
		return refused(err)
	}
	return result
}

// answer gives the answer of a reading, in time: the whole answer when the reading ends by its deadline and the
// grace after it, otherwise what the reading knew by its last report — the reading itself is left behind, the
// process ends without it.
func answer(limits inspect.Limits, reading func(progress func(inspect.Result)) inspect.Result) inspect.Result {
	var guard sync.Mutex
	known := unread("time_limit")
	whole := make(chan inspect.Result, 1)
	go func() {
		whole <- reading(func(soFar inspect.Result) {
			guard.Lock()
			known = soFar
			guard.Unlock()
		})
	}()
	select {
	case result := <-whole:
		return result
	case <-time.After(limits.Deadline + grace):
		guard.Lock()
		defer guard.Unlock()
		return known
	}
}

func main() {
	if len(os.Args) != 2 || os.Args[1] == "" {
		fmt.Fprintln(os.Stderr, "usage: dlp-inspect <file>")
		os.Exit(2)
	}
	times := limits()
	result := answer(times, func(progress func(inspect.Result)) inspect.Result {
		return read(os.Args[1], times, progress)
	})
	if err := json.NewEncoder(os.Stdout).Encode(result); err != nil {
		os.Exit(1)
	}
}
