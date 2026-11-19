package enterprise

import (
	"net/http"
	"regexp"
	"strings"

	"universitydlp/internal/core"
)

// The register of restrictions of processing (ТЗ 2.1, DT-05): a person asked to restrict the processing of their data;
// while a restriction holds, their events and closed incidents are left out of the search, the lists and the exports
// (core.HideRestricted, core.RestrictedIncidents). Rows are never deleted: lifting is recorded next to the restriction.

type restriction struct {
	ID           string `db:"id"`
	Account      string `db:"account"`
	Basis        string `db:"basis"`
	RestrictedBy string `db:"restricted_by"`
	RestrictedAt string `db:"restricted_at"`
	LiftedBy     string `db:"lifted_by"`
	LiftedAt     string `db:"lifted_at"`
	LiftReason   string `db:"lift_reason"`
}

var restrictedAccount = regexp.MustCompile(`^[\p{L}\p{N}._$-][\p{L}\p{N} ._$-]{0,199}$`)

func (r restriction) json() core.M {
	return core.M{"id": r.ID, "account": r.Account, "basis": r.Basis, "restricted_by": r.RestrictedBy, "restricted_at": r.RestrictedAt,
		"lifted_by": r.LiftedBy, "lifted_at": r.LiftedAt, "lift_reason": r.LiftReason, "active": r.LiftedAt == ""}
}

func listRestrictions(c *core.Ctx) (any, error) {
	rows, err := core.Select[restriction](c.Tx, "SELECT * FROM processing_restrictions ORDER BY restricted_at DESC")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, row.json())
	}
	return out, nil
}

func addRestriction(c *core.Ctx) (any, error) {
	var body struct {
		Account string `json:"account"`
		Basis   string `json:"basis"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	account := core.AccountName(body.Account)
	body.Basis = strings.TrimSpace(body.Basis)
	var v core.Check
	v.Pattern("account", account, restrictedAccount)
	v.Len("basis", body.Basis, 5, 1000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	active, err := core.Scalar[string](c.Tx, "SELECT id FROM processing_restrictions WHERE account=? AND lifted_at=''", account)
	if err != nil {
		return nil, err
	}
	if active != "" {
		return nil, core.Fail(http.StatusConflict, "Обработка данных этой учётной записи уже ограничена")
	}
	row := restriction{ID: core.UID(), Account: account, Basis: body.Basis, RestrictedBy: c.User.Username, RestrictedAt: core.Now()}
	if err := core.Insert(c.Tx, "processing_restrictions", &row); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "privacy.restricted", row.ID, core.M{"account": account, "basis": body.Basis}); err != nil {
		return nil, err
	}
	return core.Created(row.json()), nil
}

func liftRestriction(c *core.Ctx) (any, error) {
	var body struct {
		Reason string `json:"reason"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Reason = strings.TrimSpace(body.Reason)
	var v core.Check
	v.Len("reason", body.Reason, 5, 1000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	row, err := core.Get[restriction](c.Tx, "SELECT * FROM processing_restrictions WHERE id=?"+c.Tx.ForUpdate(), c.Param("restriction_id"))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, core.NotFound()
	}
	if row.LiftedAt != "" {
		return nil, core.Fail(http.StatusConflict, "Ограничение уже снято")
	}
	row.LiftedBy, row.LiftedAt, row.LiftReason = c.User.Username, core.Now(), body.Reason
	if _, err := c.Tx.Exec("UPDATE processing_restrictions SET lifted_by=?, lifted_at=?, lift_reason=? WHERE id=?", row.LiftedBy, row.LiftedAt, row.LiftReason, row.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "privacy.lifted", row.ID, core.M{"account": row.Account, "reason": body.Reason}); err != nil {
		return nil, err
	}
	return row.json(), nil
}
