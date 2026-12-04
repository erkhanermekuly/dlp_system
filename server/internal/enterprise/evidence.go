package enterprise

import (
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"unicode/utf8"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
)

// Evidence is stored encrypted (core.EvidenceKey) next to the SHA-256 of the original, so a download
// proves that the file is the one that was attached.

const evidenceLimit = 1 << 20

func evidenceList(c *core.Ctx) (any, error) {
	if _, err := core.AccessibleIncident(c.Tx, c.Param("incident_id"), false); err != nil {
		return nil, err
	}
	rows, err := core.Select[core.Evidence](c.Tx, "SELECT id, filename, sha256, size, created_at, author, legal_hold FROM evidence WHERE incident_id=?", c.Param("incident_id"))
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "filename": row.Filename, "sha256": row.SHA256, "size": row.Size, "created_at": row.CreatedAt, "author": row.Author, "legal_hold": row.LegalHold})
	}
	return out, nil
}

// evidenceName keeps the last path element of the name a browser sent, whichever separator it used.
func evidenceName(filename string) string {
	if filename == "" {
		filename = "evidence"
	}
	name := ""
	for _, part := range strings.Split(strings.ReplaceAll(filename, `\`, "/"), "/") {
		if part != "" && part != "." {
			name = part
		}
	}
	return core.Truncate(name, 200)
}

func evidenceUpload(c *core.Ctx) (any, error) {
	if _, err := core.AccessibleIncident(c.Tx, c.Param("incident_id"), true); err != nil {
		return nil, err
	}
	filename, data, err := upload(c, evidenceLimit)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || len(data) > evidenceLimit {
		return nil, core.Fail(http.StatusRequestEntityTooLarge, "Размер доказательства: 1 байт–1 MiB")
	}
	key, err := core.EvidenceKey()
	if err != nil {
		return nil, err
	}
	encrypted, err := core.Encrypt(key, data)
	if err != nil {
		return nil, err
	}
	sum := cryptomod.Sum(data)
	row := core.Evidence{ID: core.UID(), IncidentID: c.Param("incident_id"), Filename: evidenceName(filename), SHA256: hex.EncodeToString(sum[:]),
		Size: int64(len(data)), Encrypted: encrypted, CreatedAt: core.Now(), Author: c.User.Username}
	if err := core.Insert(c.Tx, "evidence", &row); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "evidence.added", row.ID, core.M{"incident_id": row.IncidentID, "sha256": row.SHA256}); err != nil {
		return nil, err
	}
	return core.Created(core.M{"id": row.ID, "filename": row.Filename, "sha256": row.SHA256, "size": row.Size}), nil
}

// quote percent-encodes a file name for the Content-Disposition header: everything except
// ASCII letters, digits and "_.-~/" becomes %XX of its UTF-8 bytes.
func quote(text string) string {
	var out strings.Builder
	for i := 0; i < len(text); i++ {
		b := text[i]
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("_.-~/", b) >= 0 {
			out.WriteByte(b)
		} else {
			fmt.Fprintf(&out, "%%%02X", b)
		}
	}
	return out.String()
}

func evidenceForAccess(c *core.Ctx, columns string) (*core.Evidence, error) {
	filter, args, err := core.RestrictedIncidents(c.Tx, "i")
	if err != nil {
		return nil, err
	}
	row, err := core.Get[core.Evidence](c.Tx, "SELECT "+columns+" FROM evidence e JOIN incidents i ON i.id=e.incident_id WHERE e.id=?"+filter,
		append([]any{c.Param("evidence_id")}, args...)...)
	if err == nil && row == nil {
		return nil, core.NotFound()
	}
	return row, err
}

// evidenceDownload opens a piece of evidence. AC-04: the officer states why (?reason=), and the reason is written
// to the audit log with the download.
func evidenceDownload(c *core.Ctx) (any, error) {
	if err := core.RequireConfirmation(c); err != nil {
		return nil, err
	}
	reason := strings.TrimSpace(c.Query("reason"))
	if n := utf8.RuneCountInString(reason); n < 3 || n > 500 {
		return nil, core.Invalid("reason", "Укажите основание просмотра доказательства (от 3 до 500 символов)")
	}
	row, err := evidenceForAccess(c, "e.*")
	if err != nil {
		return nil, err
	}
	var data []byte
	key, err := core.EvidenceKey()
	if err == nil {
		data, err = core.Decrypt(key, row.Encrypted)
	}
	if err != nil {
		return nil, core.Fail(http.StatusConflict, "Ошибка целостности или недоступен ключ доказательств")
	}
	if sum := cryptomod.Sum(data); hex.EncodeToString(sum) != row.SHA256 {
		return nil, core.Fail(http.StatusConflict, "Контрольная сумма не совпадает")
	}
	if err := c.Audit(c.User.Username, "evidence.downloaded", row.ID, core.M{"reason": reason, "incident_id": row.IncidentID, "filename": row.Filename}); err != nil {
		return nil, err
	}
	return &core.Response{Raw: data, ContentType: "application/octet-stream", Headers: map[string]string{
		"Content-Disposition": "attachment; filename*=UTF-8''" + quote(row.Filename),
		"X-Content-SHA256":    row.SHA256,
	}}, nil
}

// evidenceHold sets or lifts the legal hold that keeps a file out of retention.
func evidenceHold(c *core.Ctx) (any, error) {
	var body struct {
		LegalHold *bool  `json:"legal_hold"`
		Reason    string `json:"reason"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.That(body.LegalHold != nil, "legal_hold", "Поле обязательно")
	v.Len("reason", body.Reason, 5, 1000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	row, err := evidenceForAccess(c, "e.id")
	if err != nil {
		return nil, err
	}
	id := row.ID
	if !*body.LegalHold {
		protocol, err := core.Scalar[string](c.Tx, "SELECT id FROM enforcement_tests WHERE evidence_id=? LIMIT 1", id)
		if err != nil {
			return nil, err
		}
		if protocol != "" {
			return nil, core.Fail(http.StatusConflict, "Протокол испытания является основанием допуска к блокировке и должен сохраняться")
		}
	}
	if _, err := c.Tx.Exec("UPDATE evidence SET legal_hold=? WHERE id=?", *body.LegalHold, id); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "evidence.hold_changed", id, core.M{"legal_hold": *body.LegalHold, "reason": body.Reason}); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}
