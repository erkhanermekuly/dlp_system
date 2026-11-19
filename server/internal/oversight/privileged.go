package oversight

import (
	"net/http"
	"regexp"
	"strings"

	"universitydlp/internal/core"
)

// The list of privileged accounts (ТЗ 2.1, PV-01): system administrators, DLP administrators, administrators of
// databases and applications, owners of emergency accounts. Accounts are entered by hand here or come from the
// privileged groups of the directory (the directory module keeps those in step with the groups and leaves the
// ones entered by hand alone). An incident of an account on the list is of high severity at least (core.Ingest);
// the quarterly report lists them (report.go).

type privilegedRow struct {
	ID      string `db:"id"`
	Account string `db:"account"`
	Name    string `db:"name"`
	Comment string `db:"comment"`
	AddedBy string `db:"added_by"`
	AddedAt string `db:"added_at"`
	Source  string `db:"source"`
}

var accountShape = regexp.MustCompile(`^[\p{L}\p{N}._$-][\p{L}\p{N} ._$-]{0,199}$`)

func (r privilegedRow) json() core.M {
	return core.M{"id": r.ID, "account": r.Account, "name": r.Name, "comment": r.Comment, "added_by": r.AddedBy, "added_at": r.AddedAt,
		"source": r.Source}
}

func listPrivileged(c *core.Ctx) (any, error) {
	rows, err := core.Select[privilegedRow](c.Tx, "SELECT id, account, name, comment, added_by, added_at, source FROM privileged_accounts ORDER BY account")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, row.json())
	}
	return out, nil
}

func addPrivileged(c *core.Ctx) (any, error) {
	var body struct {
		Account string `json:"account"`
		Name    string `json:"name"`
		Comment string `json:"comment"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	account := core.AccountName(body.Account)
	body.Name, body.Comment = strings.TrimSpace(body.Name), strings.TrimSpace(body.Comment)
	var v core.Check
	v.Pattern("account", account, accountShape)
	v.Len("name", body.Name, 0, 200)
	v.Len("comment", body.Comment, 0, 500)
	if err := v.Err(); err != nil {
		return nil, err
	}
	known, err := core.Scalar[string](c.Tx, "SELECT id FROM privileged_accounts WHERE account=?", account)
	if err != nil {
		return nil, err
	}
	if known != "" {
		return nil, core.Fail(http.StatusConflict, "Учётная запись уже в перечне")
	}
	row := privilegedRow{ID: core.UID(), Account: account, Name: body.Name, Comment: body.Comment, AddedBy: c.User.Username, AddedAt: core.Now()}
	if _, err := c.Tx.Exec(`INSERT INTO privileged_accounts (id, account, name, comment, added_by, added_at, source) VALUES (?, ?, ?, ?, ?, ?, '')`,
		row.ID, row.Account, row.Name, row.Comment, row.AddedBy, row.AddedAt); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "privileged.account_added", row.ID, core.M{"account": account, "name": body.Name}); err != nil {
		return nil, err
	}
	return core.Created(row.json()), nil
}

func removePrivileged(c *core.Ctx) (any, error) {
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
	row, err := core.Get[privilegedRow](c.Tx, "SELECT id, account, name, comment, added_by, added_at, source FROM privileged_accounts WHERE id=?", c.Param("account_id"))
	if err != nil {
		return nil, err
	}
	if row == nil {
		return nil, core.NotFound()
	}
	if row.Account == core.AccountName(c.User.Username) {
		// Nobody takes themselves off the list of the watched (ТЗ 2.1, PV-02).
		return nil, core.Fail(http.StatusConflict, "Свою учётную запись из перечня исключить нельзя")
	}
	if row.Source != "" {
		// The next reconciliation would bring it back: the account leaves the list by leaving the group.
		return nil, core.Fail(http.StatusConflict, "Учётная запись взята из группы каталога «"+row.Source+"»: исключите её из группы")
	}
	if _, err := c.Tx.Exec("DELETE FROM privileged_accounts WHERE id=?", row.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "privileged.account_removed", row.ID, core.M{"account": row.Account, "reason": body.Reason}); err != nil {
		return nil, err
	}
	return core.M{"removed": true}, nil
}
