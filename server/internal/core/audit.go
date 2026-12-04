package core

import (
	"sync"

	"universitydlp/internal/cryptomod"
)

var (
	auditKeyOnce  sync.Once
	auditKeyValue []byte
	auditKeyErr   error
)

func auditKey() ([]byte, error) {
	auditKeyOnce.Do(func() { auditKeyValue, auditKeyErr = AuditKey() })
	return auditKeyValue, auditKeyErr
}

func auditPayload(row *Audit) []byte {
	return Canonical(M{"id": row.ID, "created_at": row.CreatedAt, "actor": row.Actor, "action": row.Action, "target": row.Target, "details": row.Details})
}

// SignedAudit appends a record to the audit log and seals it: every seal is an HMAC over the previous
// seal and the record, so a changed or removed record breaks the chain (see AuditIntegrity).
func SignedAudit(t *Tx, actor, action, target string, details any) error {
	key, err := auditKey()
	if err != nil {
		return err
	}
	if t.Postgres() {
		// One writer at a time appends to the chain.
		if _, err := t.Exec("SELECT pg_advisory_xact_lock(841935018)"); err != nil {
			return err
		}
	}
	if details == nil {
		details = M{}
	}
	// PV-06: what an emergency account does is marked and told to the head of information security.
	emergency, err := emergencyActor(t, actor)
	if err != nil {
		return err
	}
	if emergency {
		marked := ToJSON(details).Map()
		if marked == nil {
			marked = M{"details": details}
		}
		marked["emergency_account"] = true
		details = marked
	}
	row := Audit{ID: UID(), CreatedAt: Now(), Actor: Truncate(actor, 200), Action: action, Target: Truncate(target, 200), Details: ToJSON(details)}
	if err := Insert(t, "audit_log", &row); err != nil {
		return err
	}
	if emergency || action == "auth.break_glass" {
		if err := noticeEmergency(t, &row); err != nil {
			return err
		}
	}
	previous, err := Scalar[string](t, "SELECT signature FROM audit_seals ORDER BY sequence DESC LIMIT 1")
	if err != nil {
		return err
	}
	if previous == "" {
		previous = zeroSeal
	}
	signature := HMACHex(key, append([]byte(previous), auditPayload(&row)...))
	_, err = t.Exec("INSERT INTO audit_seals (audit_id, previous, signature) VALUES (?, ?, ?)", row.ID, previous, signature)
	return err
}

const zeroSeal = "0000000000000000000000000000000000000000000000000000000000000000"

// AuditIntegrity walks the whole chain and reports the first broken link, or a signed checkpoint of its end.
func AuditIntegrity(t *Tx) (M, error) {
	key, err := auditKey()
	if err != nil {
		return nil, err
	}
	rows, err := t.Query(`SELECT s.sequence, s.previous, s.signature, a.id, a.created_at, a.actor, a.action, a.target, a.details
		FROM audit_seals s LEFT JOIN audit_log a ON a.id = s.audit_id ORDER BY s.sequence`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	previous := zeroSeal
	var count, sequence int64
	for rows.Next() {
		var seal AuditSeal
		var id, createdAt, actor, action, target *string
		var details JSON
		if err := rows.Scan(&seal.Sequence, &seal.Previous, &seal.Signature, &id, &createdAt, &actor, &action, &target, &details); err != nil {
			return nil, err
		}
		if id == nil || seal.Previous != previous {
			return M{"valid": false, "failed_sequence": seal.Sequence, "reason": "Удаление записи или разрыв цепочки"}, nil
		}
		row := Audit{ID: *id, CreatedAt: *createdAt, Actor: *actor, Action: *action, Target: *target, Details: details}
		expected := HMACHex(key, append([]byte(previous), auditPayload(&row)...))
		if !cryptomod.Equal([]byte(expected), []byte(seal.Signature)) {
			return M{"valid": false, "failed_sequence": seal.Sequence, "reason": "Подпись записи не совпадает"}, nil
		}
		previous = seal.Signature
		count++
		sequence = seal.Sequence
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	rows.Close()
	// A record without a seal is either one of the first releases (audit_legacy, a closed set) or it was put in past
	// the server, or its seal was removed (from the end of the chain, where no later seal notices).
	stray, err := Scalar[string](t, `SELECT a.id FROM audit_log a WHERE NOT EXISTS (SELECT 1 FROM audit_seals s WHERE s.audit_id = a.id)
		AND NOT EXISTS (SELECT 1 FROM audit_legacy l WHERE l.audit_id = a.id) ORDER BY a.created_at LIMIT 1`)
	if err != nil {
		return nil, err
	}
	if stray != "" {
		return M{"valid": false, "failed_record": stray, "reason": "Запись без подписи: добавлена в обход сервера или лишена подписи"}, nil
	}
	total, err := Scalar[int64](t, "SELECT count(*) FROM audit_log")
	if err != nil {
		return nil, err
	}
	checkpoint := M{"sequence": sequence, "signature": previous, "verified_at": Now()}
	checkpoint["checkpoint_hmac"] = HMACHex(key, Canonical(checkpoint))
	return M{
		"valid":           true,
		"sealed":          count,
		"legacy_unsigned": total - count,
		"checkpoint":      checkpoint,
		"note":            "Сохраните checkpoint вне сервера. Защита не распространяется на компрометацию хоста с ключом HMAC.",
	}, nil
}

// AuditHMAC signs a canonical value with the audit key (checkpoints, verifiable reports).
func AuditHMAC(value any) (string, error) {
	key, err := auditKey()
	if err != nil {
		return "", err
	}
	return HMACHex(key, Canonical(value)), nil
}

// SealedDocumentIssue finds and verifies the audit entry that registered the exact document bytes.
// It verifies the entry's HMAC. Use AuditIntegrity to check the continuity of the full audit chain.
func SealedDocumentIssue(t *Tx, action, number, checksum, actor, createdAt, target string) (*Audit, error) {
	type entry struct {
		Audit
		Previous  string `db:"previous"`
		Signature string `db:"signature"`
	}
	match := "json_extract(a.details, '$.number')=? AND json_extract(a.details, '$.sha256')=?"
	if t.Postgres() {
		match = "a.details->>'number'=? AND a.details->>'sha256'=?"
	}
	where := "a.action=? AND a.actor=? AND a.created_at>=? AND " + match
	args := []any{action, actor, createdAt, number, checksum}
	if target != "" {
		where += " AND a.target=?"
		args = append(args, target)
	}
	rows, err := Select[entry](t, "SELECT a.*, s.previous, s.signature FROM audit_log a JOIN audit_seals s ON s.audit_id=a.id WHERE "+where, args...)
	if err != nil || len(rows) == 0 {
		return nil, err
	}
	key, err := auditKey()
	if err != nil {
		return nil, err
	}
	for i := range rows {
		row := &rows[i]
		expected := HMACHex(key, append([]byte(row.Previous), auditPayload(&row.Audit)...))
		if SameText(expected, row.Signature) {
			return &row.Audit, nil
		}
	}
	return nil, nil
}
