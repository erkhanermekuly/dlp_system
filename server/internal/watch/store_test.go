package watch

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"

	"universitydlp/internal/core"
)

func TestRecordingIsSealedAndBoundToItsName(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DLP_RECORDINGS_DIR", filepath.Join(dir, "recordings"))
	t.Setenv("DLP_RECORDING_KEY", "")
	t.Setenv("DLP_RECORDING_KEY_FILE", filepath.Join(dir, "keys", "recordings.key"))
	order := core.UID()
	key := order + "/2026-11-11/" + core.UID() + ".bin"
	picture := append([]byte{0xFF, 0xD8, 0xFF}, bytes.Repeat([]byte("screen "), 200)...)
	if err := putRecording(key, picture); err != nil {
		t.Fatal(err)
	}
	path, _ := core.RecordingPath(key)
	sealed, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed, picture[:32]) {
		t.Fatal("the picture is readable in the storage folder")
	}
	opened, err := getRecording(key)
	if err != nil || !bytes.Equal(opened, picture) {
		t.Fatalf("the picture does not open: %v", err)
	}
	// A file put under another name does not open: the name is part of the seal.
	other := order + "/2026-11-11/" + core.UID() + ".bin"
	otherPath, _ := core.RecordingPath(other)
	if err := os.WriteFile(otherPath, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := getRecording(other); err == nil {
		t.Fatal("a moved file opened")
	}
	sealed[len(sealed)-1] ^= 1
	if err := os.WriteFile(path, sealed, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := getRecording(key); err == nil {
		t.Fatal("a changed file opened")
	}
	for _, bad := range []string{"", ".", "../outside.bin", "a/../../outside.bin", "/etc/passwd"} {
		if _, err := core.RecordingPath(bad); err == nil {
			t.Fatalf("storage key %q was accepted", bad)
		}
	}
	if err := removeRecordings("../" + order); err == nil {
		t.Fatal("an order that is not an identifier was accepted")
	}
	if err := removeRecordings(order); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Dir(filepath.Dir(path))); !os.IsNotExist(err) {
		t.Fatal("the recordings of the order were not deleted")
	}
}

func TestOnlyWhatWasRecordedUnderTheOrderIsAccepted(t *testing.T) {
	now := time.Now()
	device, another := core.UID(), core.UID()
	order := &core.WatchOrder{ID: core.UID(), Username: "Ivanov", EndpointID: &device, Status: "active",
		StartsAt: core.Stamp(now.Add(-time.Hour)), ExpiresAt: core.Stamp(now.Add(24 * time.Hour))}
	inside, before, after := core.Stamp(now.Add(-time.Minute)), core.Stamp(now.Add(-2*time.Hour)), core.Stamp(now.Add(25*time.Hour))
	check := func(name string, want bool, got bool) {
		t.Helper()
		if want != got {
			t.Fatalf("%s: accepted=%v, expected %v", name, got, want)
		}
	}
	check("in force", true, acceptable(order, device, `KAZUTB\ivanov`, inside))
	check("another user", false, acceptable(order, device, "petrov", inside))
	check("another computer", false, acceptable(order, another, "ivanov", inside))
	check("before the order", false, acceptable(order, device, "ivanov", before))
	check("a workstation clock five minutes behind", true, acceptable(order, device, "ivanov", core.Stamp(now.Add(-65*time.Minute))))
	check("after the term", false, acceptable(order, device, "ivanov", after))
	check("no order", false, acceptable(nil, device, "ivanov", inside))

	order.Status, order.EndedAt = "ended", core.Stamp(now.Add(-10*time.Minute))
	check("recorded before the end, delivered later", true, acceptable(order, device, "ivanov", core.Stamp(now.Add(-30*time.Minute))))
	check("recorded after the end", false, acceptable(order, device, "ivanov", inside))
	order.EndedAt = core.Stamp(now.Add(-8 * 24 * time.Hour))
	order.StartsAt = core.Stamp(now.Add(-9 * 24 * time.Hour))
	check("delivered more than a week after the end", false, acceptable(order, device, "ivanov", core.Stamp(now.Add(-8*24*time.Hour-time.Hour))))
	order.Status, order.EndedAt = "pending", ""
	check("not approved", false, acceptable(order, device, "ivanov", inside))
	order.Status, order.PurgedAt = "active", core.Now()
	check("recordings already deleted", false, acceptable(order, device, "ivanov", inside))
}
