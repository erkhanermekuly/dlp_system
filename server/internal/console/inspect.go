package console

import (
	"io"
	"strings"

	"universitydlp/internal/core"
	"universitydlp/internal/inspect"
)

// inspectDocument checks an uploaded document against the published policies. The type of the file is told by its
// bytes; an archive is opened and each of its documents read; reference documents and exports of exact data are
// looked for as the agent looks for them. The document and the extracted text are neither stored nor returned.
func inspectDocument(c *core.Ctx) (any, error) {
	file, header, err := c.R.FormFile("file")
	if err != nil {
		return nil, core.Invalid("file", "Поле обязательно")
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, inspect.MaxDocumentBytes+1))
	if err != nil {
		return nil, core.Fail(400, "Не удалось прочитать файл")
	}
	filename := core.Truncate(header.Filename, 200)
	var result inspect.Result
	if len(data) > inspect.MaxDocumentBytes {
		result = inspect.Result{Status: "not_inspected", Reason: "size_limit", KeyContainers: core.KeyContainers(data)}
	} else {
		// Reading may take seconds (an archive, OCR): the database (SQLite has a single connection) is not held meanwhile.
		if err := c.Tx.Commit(); err != nil {
			return nil, err
		}
		c.Tx = nil
		result = inspect.Isolated(filename, data)
		if c.Tx, err = c.App.DB.Begin(); err != nil {
			return nil, err
		}
	}
	keys := []any{}
	for _, kind := range result.KeyContainers {
		keys = append(keys, kind)
	}
	classifications := []any{}
	for _, item := range result.Classifications {
		classifications = append(classifications, item)
	}
	active, err := core.ActivePolicies(c.Tx, false)
	if err != nil {
		return nil, err
	}
	if result.Status == "inspected" {
		configs := make([]core.PolicyConfig, len(active))
		for i := range active {
			configs[i] = active[i].Config
		}
		if ids := core.ReferencedContentSets(configs); len(ids) > 0 {
			sets, err := core.LoadContentSets(c.Tx, ids)
			if err != nil {
				return nil, err
			}
			key, err := core.EDMKey(c.Tx)
			if err != nil {
				return nil, err
			}
			for _, item := range core.MatchContentSets(result.Text, key, sets) {
				classifications = append(classifications, item)
			}
		}
	}
	details := core.M{"filename": filename, "classifications": classifications, "key_containers": keys, "inspection_status": result.Status, "reason": result.Reason}
	if result.Status == "inspected" {
		details["text"] = result.Text
	}
	matches := []core.M{}
	for i := range active {
		// «Content not inspected» rules are decided too: an encrypted archive is what they are for.
		if result.Status != "inspected" && active[i].Config.Condition != "uninspected" {
			continue
		}
		evaluated := core.Evaluate(&active[i].Config, "file.inspected", details, false)
		if evaluated["evaluation_status"] == "timeout" {
			result.Status, result.Reason = "not_inspected", "Лимит времени правила: "+active[i].Name
		}
		if evaluated["matched"] == true {
			matches = append(matches, core.M{"id": active[i].ID, "name": active[i].Name, "severity": active[i].Config.Severity})
		}
	}
	if err := c.Audit(c.User.Username, "content.inspected", filename, core.M{"status": result.Status, "matches": len(matches), "format": result.Format}); err != nil {
		return nil, err
	}
	out := core.M{"status": result.Status, "matches": matches, "key_containers": keys, "classifications": classifications, "format": result.Format,
		"note": "Содержимое не сохраняется. Тип файла определяется по содержимому, архивы ZIP, RAR, 7z, tar и gzip открываются."}
	inspect.Describe(result, out)
	if language := inspect.OCRLanguages(); language != "" {
		out["ocr_languages"] = language
	}
	if strings.TrimSpace(result.Reason) != "" {
		out["reason"] = result.Reason
	}
	return out, nil
}
