// Package content keeps the reference documents and the exports of exact data (ТЗ 2.1, CI-06 and CI-07) and hands
// them to agents. A reference document is uploaded, read by the isolated parser and kept only as the hashes of its
// shingles; an export of exact data is hashed in the browser of the officer with the key of the installation and
// arrives as hashes only. Policies with the conditions «fingerprint» (a share of a document found) and «edm» (rows of
// an export found) use them; the agent receives the sets its policies name.
package content

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"

	"universitydlp/internal/core"
	"universitydlp/internal/inspect"
)

func init() {
	core.RegisterModule(core.Module{Name: "content", Routes: register})
}

const (
	maxRows    = 300000
	maxColumns = 12
	// A reference document of fewer sampled shingles is too short to be told apart from ordinary text.
	minShingles = 8
)

func register(app *core.App) {
	app.Route("GET /api/v1/content-sets", core.Permission("policies"), listSets)
	app.Route("POST /api/v1/content-sets/fingerprints", core.Permission("policies"), createFingerprint)
	app.Route("POST /api/v1/content-sets/edm", core.Permission("policies"), createExport)
	app.Route("GET /api/v1/content-sets/edm-key", core.Permission("policies"), edmKey)
	app.Route("POST /api/v1/content-sets/{set_id}/archive", core.Permission("policies"), archiveSet)
	app.Route("GET /api/v1/agents/content-sets", core.Agent, agentSets)
}

func setJSON(set *core.ContentSet, usedBy []string) core.M {
	var settings any
	_ = set.Settings.Decode(&settings)
	return core.M{"id": set.ID, "kind": set.Kind, "name": set.Name, "description": set.Description, "settings": settings,
		"items": set.Items, "status": set.Status, "created_by": set.CreatedBy, "created_at": set.CreatedAt, "updated_at": set.UpdatedAt,
		"used_by": usedBy}
}

func listSets(c *core.Ctx) (any, error) {
	sets, err := core.Select[core.ContentSet](c.Tx, "SELECT id, kind, name, description, settings, '' AS data, items, status, created_by, created_at, updated_at FROM content_sets ORDER BY created_at DESC")
	if err != nil {
		return nil, err
	}
	policies, err := core.ActivePolicies(c.Tx, true)
	if err != nil {
		return nil, err
	}
	used := map[string][]string{}
	for _, policy := range policies {
		if policy.Config.Condition == "fingerprint" || policy.Config.Condition == "edm" {
			used[policy.Config.Value] = append(used[policy.Config.Value], policy.Name)
		}
	}
	out := []core.M{}
	for i := range sets {
		names := used[sets[i].ID]
		if names == nil {
			names = []string{}
		}
		out = append(out, setJSON(&sets[i], names))
	}
	return out, nil
}

// createFingerprint reads an uploaded reference document and keeps the hashes of its shingles; the document and its
// text are not kept.
func createFingerprint(c *core.Ctx) (any, error) {
	file, header, err := c.R.FormFile("file")
	if err != nil {
		return nil, core.Invalid("file", "Выберите документ")
	}
	defer file.Close()
	name := strings.TrimSpace(c.R.FormValue("name"))
	description := strings.TrimSpace(c.R.FormValue("description"))
	if name == "" {
		name = header.Filename
	}
	var v core.Check
	v.Len("name", name, 2, 200)
	v.Len("description", description, 0, 2000)
	if err := v.Err(); err != nil {
		return nil, err
	}
	data, err := io.ReadAll(io.LimitReader(file, inspect.MaxDocumentBytes+1))
	if err != nil {
		return nil, core.Fail(400, "Не удалось прочитать файл")
	}
	if len(data) > inspect.MaxDocumentBytes {
		return nil, core.Invalid("file", "Документ больше 25 МиБ")
	}
	filename := core.Truncate(header.Filename, 200)
	// Reading may take seconds: the database is not held meanwhile.
	if err := c.Tx.Commit(); err != nil {
		return nil, err
	}
	c.Tx = nil
	result := inspect.Isolated(filename, data)
	if c.Tx, err = c.App.DB.Begin(); err != nil {
		return nil, err
	}
	if result.Status != "inspected" {
		return nil, core.Invalid("file", "Текст документа не прочитан: "+result.Reason)
	}
	shingles := core.Shingles(result.Text)
	if len(shingles) < minShingles {
		return nil, core.Invalid("file", "В документе слишком мало текста: нужно хотя бы несколько абзацев")
	}
	now := core.Now()
	settings, _ := json.Marshal(core.M{"filename": filename, "format": result.Format, "words": len(core.Words(result.Text))})
	set := core.ContentSet{ID: core.UID(), Kind: "fingerprint", Name: name, Description: description, Settings: settings,
		Data: core.PackHashes(shingles), Items: int64(len(shingles)), Status: "active", CreatedBy: c.User.Username, CreatedAt: now, UpdatedAt: now}
	if err := core.Insert(c.Tx, "content_sets", &set); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "content_set.created", set.ID, core.M{"kind": set.Kind, "name": set.Name, "filename": filename, "items": set.Items}); err != nil {
		return nil, err
	}
	return core.Created(setJSON(&set, []string{})), nil
}

// createExport keeps an export of exact data hashed in the browser: each cell is 16 hexadecimal digits (the keyed
// hash) or empty.
func createExport(c *core.Ctx) (any, error) {
	var body struct {
		Name          string           `json:"name"`
		Description   string           `json:"description"`
		Columns       []core.EDMColumn `json:"columns"`
		MinimumFields int              `json:"minimum_fields"`
		Rows          [][]string       `json:"rows"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	body.Name, body.Description = strings.TrimSpace(body.Name), strings.TrimSpace(body.Description)
	var v core.Check
	v.Len("name", body.Name, 2, 200)
	v.Len("description", body.Description, 0, 2000)
	v.That(len(body.Columns) >= 1 && len(body.Columns) <= maxColumns, "columns", "Нужен от 1 до 12 столбцов")
	v.That(len(body.Rows) >= 1 && len(body.Rows) <= maxRows, "rows", "Нужна хотя бы одна строка и не больше 300 000")
	v.Range("minimum_fields", body.MinimumFields, 1, max(1, len(body.Columns)))
	for i, column := range body.Columns {
		column.Name = strings.TrimSpace(column.Name)
		body.Columns[i] = column
		v.Len("columns", column.Name, 1, 100)
		v.OneOf("columns", column.Type, core.EDMTypes...)
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	hashes := make([]uint64, 0, len(body.Rows)*len(body.Columns))
	for _, row := range body.Rows {
		if len(row) != len(body.Columns) {
			return nil, core.Invalid("rows", "В каждой строке столько значений, сколько столбцов")
		}
		filled := 0
		for _, cell := range row {
			if cell == "" {
				hashes = append(hashes, 0)
				continue
			}
			raw, err := hex.DecodeString(cell)
			if err != nil || len(raw) != 8 {
				return nil, core.Invalid("rows", "Значения передаются только хешами (16 шестнадцатеричных цифр)")
			}
			var h uint64
			for _, b := range raw {
				h = h<<8 | uint64(b)
			}
			hashes = append(hashes, h)
			filled++
		}
		if filled == 0 {
			return nil, core.Invalid("rows", "Пустая строка выгрузки")
		}
	}
	now := core.Now()
	settings, _ := json.Marshal(core.EDMSettings{Columns: body.Columns, MinimumFields: body.MinimumFields})
	set := core.ContentSet{ID: core.UID(), Kind: "edm", Name: body.Name, Description: body.Description, Settings: settings,
		Data: core.PackHashes(hashes), Items: int64(len(body.Rows)), Status: "active", CreatedBy: c.User.Username, CreatedAt: now, UpdatedAt: now}
	if err := core.Insert(c.Tx, "content_sets", &set); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "content_set.created", set.ID, core.M{"kind": set.Kind, "name": set.Name, "rows": set.Items, "columns": body.Columns}); err != nil {
		return nil, err
	}
	return core.Created(setJSON(&set, []string{})), nil
}

// edmKey gives the console the key it hashes the values of an export with. Who read it is audited.
func edmKey(c *core.Ctx) (any, error) {
	key, err := core.EDMKey(c.Tx)
	if err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "content_set.key_read", "edm_key", core.M{}); err != nil {
		return nil, err
	}
	return core.M{"key": base64.StdEncoding.EncodeToString(key), "types": core.EDMTypes}, nil
}

func archiveSet(c *core.Ctx) (any, error) {
	set, err := core.Get[core.ContentSet](c.Tx, "SELECT * FROM content_sets WHERE id=?"+c.Tx.ForUpdate(), c.Param("set_id"))
	if err != nil {
		return nil, err
	}
	if set == nil {
		return nil, core.NotFound()
	}
	if set.Status == "archived" {
		return setJSON(set, []string{}), nil
	}
	set.Status, set.UpdatedAt = "archived", core.Now()
	if _, err := c.Tx.Exec("UPDATE content_sets SET status=?, updated_at=?, data='' WHERE id=?", set.Status, set.UpdatedAt, set.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "content_set.archived", set.ID, core.M{"kind": set.Kind, "name": set.Name}); err != nil {
		return nil, err
	}
	return setJSON(set, []string{}), nil
}

// agentSets hands an agent the sets its policies name, with the key of exact data.
func agentSets(c *core.Ctx) (any, error) {
	assigned, err := core.AssignedPolicies(c.Tx, c.Endpoint)
	if err != nil {
		return nil, err
	}
	configs := make([]core.PolicyConfig, len(assigned))
	for i := range assigned {
		configs[i] = assigned[i].Config
	}
	ids := core.ReferencedContentSets(configs)
	version, err := core.ContentSetsVersion(c.Tx, ids)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	if len(ids) > 0 {
		sets, err := core.LoadContentSets(c.Tx, ids)
		if err != nil {
			return nil, err
		}
		for _, set := range sets {
			out = append(out, core.M{"id": set.ID, "kind": set.Kind, "name": set.Name, "columns": set.Columns,
				"minimum_fields": set.MinimumFields, "hashes": core.PackHashes(set.Hashes)})
		}
	}
	answer := core.M{"version": version, "sets": out}
	if len(out) > 0 {
		key, err := core.EDMKey(c.Tx)
		if err != nil {
			return nil, err
		}
		answer["edm_key"] = base64.StdEncoding.EncodeToString(key)
	}
	return answer, nil
}
