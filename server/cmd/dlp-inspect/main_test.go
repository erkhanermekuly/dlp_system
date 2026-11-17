package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"universitydlp/internal/inspect"
)

func found(result inspect.Result, id string) bool {
	for _, item := range result.Classifications {
		if item["id"] == id {
			return true
		}
	}
	return false
}

// A file that cannot be read is an answer, not a failure of the module.
func TestEveryFileGetsAnAnswer(t *testing.T) {
	folder := t.TempDir()
	file := filepath.Join(folder, "заявление.txt")
	if err := os.WriteFile(file, []byte("ИИН 900515300018, конфиденциально"), 0o600); err != nil {
		t.Fatal(err)
	}
	if result := read(file, inspect.ServerLimits, nil); result.Status != "inspected" || result.Format != "text" || !found(result, "kz_iin") {
		t.Fatalf("a text file: %+v", result)
	}
	for name, path := range map[string]string{"a file that is not there": filepath.Join(folder, "gone.txt"), "a folder": folder} {
		if result := read(path, inspect.ServerLimits, nil); result.Status != "not_inspected" || result.Reason != "unreadable" || result.Format != "unknown" {
			t.Errorf("%s: %+v", name, result)
		}
	}
}

// The agent names the time of a reading; without it, or with nonsense, the times are those of the server.
func TestTimeOfAReadingIsNamedByTheAgent(t *testing.T) {
	for value, want := range map[string]inspect.Limits{
		"8":     {Deadline: 8 * time.Second, ReadingTime: 7 * time.Second},
		"10":    {Deadline: 10 * time.Second, ReadingTime: 8750 * time.Millisecond},
		"0.4":   {Deadline: 400 * time.Millisecond, ReadingTime: 350 * time.Millisecond},
		"":      inspect.ServerLimits,
		"soon":  inspect.ServerLimits,
		"0":     inspect.ServerLimits,
		"-3":    inspect.ServerLimits,
		"86400": inspect.ServerLimits,
	} {
		t.Setenv("DLP_INSPECT_BUDGET", value)
		if got := limits(); got != want {
			t.Errorf("DLP_INSPECT_BUDGET=%q: %+v, want %+v", value, got, want)
		}
	}
}

// The module answers in time whatever the reader is busy with: with the whole answer when there is one, with
// what was known by the last report when there is not.
func TestAnswerComesInTime(t *testing.T) {
	short := inspect.Limits{Deadline: 100 * time.Millisecond, ReadingTime: 80 * time.Millisecond}
	whole := inspect.Result{Status: "inspected", Format: "zip"}
	partial := inspect.Result{Status: "inspected", Format: "zip", Partial: true, UnreadLimit: 1, Limit: "time_limit"}

	if got := answer(short, func(func(inspect.Result)) inspect.Result { return whole }); got.Status != "inspected" || got.Partial {
		t.Fatalf("a reading that ended in time: %+v", got)
	}

	// A reader that is still busy after its deadline and the grace: the last thing it reported is the answer.
	release := make(chan struct{})
	defer close(release)
	started := time.Now()
	got := answer(short, func(progress func(inspect.Result)) inspect.Result {
		progress(inspect.Result{Status: "not_inspected", Reason: "time_limit", Format: "zip", Partial: true, UnreadLimit: 1, Limit: "time_limit"})
		progress(partial)
		<-release
		return whole
	})
	if took := time.Since(started); took < short.Deadline+grace || took > short.Deadline+grace+2*time.Second {
		t.Fatalf("the answer came after %s", took)
	}
	if got.Status != "inspected" || !got.Partial || got.Limit != "time_limit" {
		t.Fatalf("a reading out of time: %+v", got)
	}

	// A reader that never reported anything: the file was not read in time.
	got = answer(short, func(func(inspect.Result)) inspect.Result {
		<-release
		return whole
	})
	if got.Status != "not_inspected" || got.Reason != "time_limit" || got.Format != "unknown" {
		t.Fatalf("a reading that knew nothing in time: %+v", got)
	}
}
