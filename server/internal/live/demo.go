package live

import (
	"encoding/hex"
	"fmt"
	"strconv"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
)

// A recorded viewing for the demo fixture ("dlp-server seed-demo"): about a minute of the screen of DEMO-PC-005
// made of drawn pictures (core.DemoPicture), with a moment the screen was locked. Nothing here comes from a real
// computer.

const demoHost = "DEMO-PC-005"

var demoScreens = []struct{ process, title string }{
	{"winword.exe", "ДЕМО Отчёт кафедры.docx — Word"},
	{"excel.exe", "ДЕМО Ведомость.xlsx — Excel"},
	{"msedge.exe", "ДЕМО Облачный диск — Microsoft Edge"},
}

func seedDemo(t *core.Tx, _ *core.App) error {
	endpoint, err := core.Get[core.Endpoint](t, "SELECT * FROM endpoints WHERE hostname=?", demoHost)
	if err != nil || endpoint == nil {
		return err
	}
	if seeded, err := core.Scalar[string](t, "SELECT id FROM live_recordings WHERE endpoint_id=?", endpoint.ID); err != nil || seeded != "" {
		return err
	}
	const officer, reason = "ib.aigerim", "ДЕМО: проверка сообщения о передаче ведомости на облачный диск"
	id, viewID := core.UID(), core.UID()
	day := time.Now().AddDate(0, 0, -3)
	started := time.Date(day.Year(), day.Month(), day.Day(), 10, 15, 0, 0, time.Local)
	if _, err := t.Exec(`INSERT INTO live_recordings (`+recordingColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, '', '', '', 0, 0, ?)`,
		id, endpoint.ID, endpoint.Hostname, endpoint.Username, viewID, reason, officer, core.Stamp(started), core.Stamp(started.AddDate(0, 0, core.RetentionDefault(core.LiveRecordingsDays)))); err != nil {
		return err
	}
	// A picture every second and a half; the screen is locked for six seconds in the middle.
	seq, size, at := 0, 0, started
	for i := 0; i < 40; i++ {
		if i > 20 && i < 25 {
			continue
		}
		at = started.Add(time.Duration(i) * 1500 * time.Millisecond)
		seq++
		part := min(i/14, len(demoScreens)-1)
		state, process, title, key, picture := "streaming", demoScreens[part].process, demoScreens[part].title, "", []byte(nil)
		if i == 20 {
			state, process, title = "locked", "", ""
		} else {
			picture = core.DemoPicture(part, i)
			key = "live/" + id + "/" + strconv.Itoa(seq) + ".bin"
			if err := core.PutRecording(key, picture); err != nil {
				return err
			}
		}
		sum := cryptomod.Sum(picture)
		if _, err := t.Exec(`INSERT INTO live_recording_frames (recording_id, seq, at_ms, captured_at, state, process, window_title, width, height, monitor, monitors, size, sha256, storage_key)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, ?, ?, ?)`, id, seq, at.Sub(started).Milliseconds(), core.Stamp(at), state, process, title,
			core.DemoWidth, core.DemoHeight, len(picture), hex.EncodeToString(sum[:]), key); err != nil {
			return err
		}
		size += len(picture)
	}
	ended := at.Add(frameSpan)
	if _, err := t.Exec("UPDATE live_recordings SET ended_at=?, ended_how='stopped', last_frame_at=?, frames=?, bytes=? WHERE id=?",
		core.Stamp(ended), core.Stamp(at), seq, size, id); err != nil {
		return err
	}
	for _, record := range []struct {
		action  string
		details core.M
	}{
		{"live.recording_started", core.M{"hostname": endpoint.Hostname, "username": endpoint.Username, "view_id": viewID, "recording_id": id, "synthetic": true}},
		{"live.recording_stopped", core.M{"hostname": endpoint.Hostname, "recording_id": id, "view_id": viewID, "how": "stopped", "frames": seq, "bytes": size,
			"seconds": int(ended.Sub(started).Seconds()), "synthetic": true}},
	} {
		if err := core.SignedAudit(t, officer, record.action, endpoint.ID, record.details); err != nil {
			return err
		}
	}
	fmt.Println("Demo live control: a recorded viewing of", demoHost, "of", seq, "pictures")
	return nil
}
