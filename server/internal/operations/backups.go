package operations

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"

	"universitydlp/internal/core"
)

// backupView is a report of the backup service as the console reads it.
type backupView struct {
	ID           string `json:"id"`
	Kind         string `json:"kind"`
	Status       string `json:"status"`
	OccurredAt   string `json:"occurred_at"`
	ReceivedAt   string `json:"received_at"`
	ArchiveName  string `json:"archive_name"`
	SHA256       string `json:"sha256"`
	Size         int64  `json:"size"`
	Verification string `json:"verification"`
}

func backupJSON(run *core.BackupRun) *backupView {
	return &backupView{run.ID, run.Kind, run.Status, run.OccurredAt, run.ReceivedAt, run.ArchiveName, run.SHA256, run.Size, run.Verification}
}

func listBackups(c *core.Ctx) (any, error) {
	runs, err := core.Select[core.BackupRun](c.Tx, "SELECT * FROM backup_runs ORDER BY received_at DESC LIMIT 100")
	if err != nil {
		return nil, err
	}
	out := []*backupView{}
	for i := range runs {
		out = append(out, backupJSON(&runs[i]))
	}
	return out, nil
}

var (
	archiveNameShape = regexp.MustCompile(`^[^\x00-\x1f\x7f/\\]+$`)
	sha256Shape      = regexp.MustCompile(`^[a-fA-F0-9]{64}$`)
	// The moment of a report: ISO 8601 with a time zone, seconds and the colon of the offset optional.
	momentLayouts = []string{time.RFC3339Nano, "2006-01-02T15:04:05.999999999Z0700", "2006-01-02T15:04Z07:00", "2006-01-02T15:04Z0700"}
)

const maxArchiveSize = 100 << 40 // 100 TiB

// runID reads a UUID in any of its usual spellings and returns the canonical one.
func runID(value string) (string, bool) {
	id := strings.ToLower(value)
	switch {
	case strings.HasPrefix(id, "urn:uuid:"):
		id = id[9:]
	case len(id) == 38 && id[0] == '{' && id[37] == '}':
		id = id[1:37]
	case len(id) == 32 && !strings.Contains(id, "-"):
		id = id[0:8] + "-" + id[8:12] + "-" + id[12:16] + "-" + id[16:20] + "-" + id[20:]
	}
	return id, core.IsUUID(id)
}

func reportMoment(value string) (time.Time, bool) {
	value = strings.TrimSpace(value)
	if len(value) > 10 && value[10] == ' ' {
		value = value[:10] + "T" + value[11:]
	}
	for _, layout := range momentLayouts {
		if moment, err := time.Parse(layout, value); err == nil {
			return moment, true
		}
	}
	return time.Time{}, false
}

// backupReport records what the backup service says about a finished backup or restore test. The server
// never sees the archive; the report is an assertion of the service, kept as such. Repeating a report
// with the same identifier is safe.
func backupReport(c *core.Ctx) (any, error) {
	var body struct {
		RunID        string `json:"run_id"`
		Kind         string `json:"kind"`
		Status       string `json:"status"`
		OccurredAt   string `json:"occurred_at"`
		ArchiveName  string `json:"archive_name"`
		SHA256       string `json:"sha256"`
		Size         *int64 `json:"size"`
		Verification string `json:"verification"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	id, isUUID := runID(body.RunID)
	v.That(isUUID, "run_id", "Идентификатор отчёта должен быть UUID")
	v.OneOf("kind", body.Kind, "backup", "restore")
	v.OneOf("status", body.Status, "succeeded", "failed")
	occurred, aware := reportMoment(body.OccurredAt)
	v.That(aware, "occurred_at", "Время результата должно быть в формате ISO 8601 с часовым поясом")
	v.Len("archive_name", body.ArchiveName, 1, 200)
	v.Pattern("archive_name", body.ArchiveName, archiveNameShape)
	v.Pattern("sha256", body.SHA256, sha256Shape)
	v.That(body.Size != nil, "size", "Поле обязательно")
	v.That(body.Size == nil || *body.Size >= 0 && *body.Size <= maxArchiveSize, "size", "Значение вне допустимых границ")
	v.Len("verification", body.Verification, 0, 1000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	succeeded := body.Status == "succeeded"
	v.That(!occurred.After(time.Now().Add(5*time.Minute)), "", "Время результата не может быть в будущем")
	v.That(!succeeded || *body.Size > 0, "", "Пустой архив не подтверждает успешную копию")
	v.That(body.Kind != "restore" || !succeeded || utf8.RuneCountInString(strings.TrimSpace(body.Verification)) >= 20, "", "Опишите выполненную проверку восстановления")
	if err := v.Err(); err != nil {
		return nil, err
	}
	// The service has a token of its own that opens nothing but this route. It is read at every call.
	expected := os.Getenv("DLP_BACKUP_REPORT_TOKEN")
	if file := os.Getenv("DLP_BACKUP_REPORT_TOKEN_FILE"); expected == "" && file != "" {
		content, err := os.ReadFile(file)
		if err != nil {
			return nil, err
		}
		expected = strings.TrimSpace(string(content))
	}
	if expected == "" {
		expected = core.SecretValue("backup_report_token")
	}
	received := strings.TrimPrefix(c.R.Header.Get("Authorization"), "Bearer ")
	if expected == "" || !core.SameText(expected, received) {
		return nil, core.Fail(http.StatusUnauthorized, "")
	}
	run := core.BackupRun{ID: id, Kind: body.Kind, Status: body.Status, OccurredAt: pythonISO(occurred.UTC()), ReceivedAt: core.Now(),
		ArchiveName: body.ArchiveName, SHA256: strings.ToLower(body.SHA256), Size: *body.Size, Verification: body.Verification}
	existing, err := core.Get[core.BackupRun](c.Tx, "SELECT * FROM backup_runs WHERE id=?", id)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		run.ReceivedAt = existing.ReceivedAt
		if run != *existing {
			return nil, core.Fail(http.StatusConflict, "Идентификатор отчёта уже использован с другими данными")
		}
		return core.M{"id": id, "duplicate": true}, nil
	}
	if err := core.Insert(c.Tx, "backup_runs", &run); err != nil {
		return nil, err
	}
	if err := c.Audit("backup-service", "backup."+run.Kind+"."+run.Status, run.ID, core.M{"sha256": run.SHA256, "size": run.Size, "reported_at": run.OccurredAt}); err != nil {
		return nil, err
	}
	return core.M{"id": id, "duplicate": false}, nil
}
