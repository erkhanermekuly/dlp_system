package console

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"universitydlp/internal/core"
	"universitydlp/internal/inspect"
)

// checkPolicy is PL-05: the check of a rule before it is published — its fields, its condition, and whether it
// repeats or conflicts with the active policies. The console runs it before «Опубликовать» and shows the result.
func checkPolicy(c *core.Ctx) (any, error) {
	var body struct {
		ID     string          `json:"id"`
		Policy json.RawMessage `json:"policy"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var config core.PolicyConfig
	switch {
	case body.Policy != nil:
		config = core.DefaultPolicy()
		if err := json.Unmarshal(body.Policy, &config); err != nil {
			return nil, core.Invalid("policy", "Политика передана в неверном формате")
		}
	case body.ID != "":
		policy, err := core.Get[core.Policy](c.Tx, "SELECT * FROM policies WHERE id=?", body.ID)
		if err != nil {
			return nil, err
		}
		if policy == nil {
			return nil, core.NotFound()
		}
		config = core.ParsePolicy(policy.Config)
	default:
		return nil, core.Invalid("policy", "Укажите политику или её идентификатор")
	}
	active, err := core.ActivePolicies(c.Tx, true)
	if err != nil {
		return nil, err
	}
	findings := core.CheckPolicy(&config, body.ID, active)
	blocking := false
	for _, finding := range findings {
		blocking = blocking || finding.Kind == "missing" || finding.Kind == "invalid" || finding.Kind == "duplicate"
	}
	return core.M{"findings": findings, "can_publish": !blocking, "checked_against": len(active)}, nil
}

// MaxCorpusFiles bounds one test of a policy on a set of documents (PL-06).
const MaxCorpusFiles = 50

// corpusSite is the site the documents of a test are taken as sent to: for a rule limited to sites, the first of them
// that its exceptions do not spare, so that only the content decides; "" for a rule of every site.
func corpusSite(config *core.PolicyConfig) string {
	domains := core.SiteDomains(config.Sites)
	for _, domain := range domains {
		spared := false
		for _, exception := range config.Exceptions {
			exception = strings.ToLower(strings.TrimSpace(exception))
			spared = spared || exception != "" && strings.Contains(domain, exception)
		}
		if !spared {
			return domain
		}
	}
	if len(domains) > 0 {
		return domains[0]
	}
	return ""
}

// corpusTest is PL-06: a rule that is not published yet is tried on a set of control documents the officer uploads;
// every document is read by the same parsers as on the agents, and the answer says how many match and which.
func corpusTest(c *core.Ctx) (any, error) {
	if err := c.R.ParseMultipartForm(32 << 20); err != nil {
		return nil, core.Invalid("files", "Загрузите документы формой multipart/form-data")
	}
	config, err := core.BindPolicy([]byte(c.R.FormValue("policy")))
	if err != nil {
		return nil, err
	}
	files := c.R.MultipartForm.File["files"]
	if len(files) == 0 {
		return nil, core.Invalid("files", "Загрузите хотя бы один документ")
	}
	if len(files) > MaxCorpusFiles {
		return nil, core.Invalid("files", "Не больше 50 документов за один тест")
	}
	type document struct {
		name string
		data []byte
	}
	documents := []document{}
	for _, header := range files {
		file, err := header.Open()
		if err != nil {
			return nil, core.Fail(http.StatusBadRequest, "Не удалось прочитать файл")
		}
		data, err := io.ReadAll(io.LimitReader(file, inspect.MaxDocumentBytes+1))
		file.Close()
		if err != nil {
			return nil, core.Fail(http.StatusBadRequest, "Не удалось прочитать файл")
		}
		documents = append(documents, document{core.Truncate(header.Filename, 200), data})
	}
	// Reading may take long (archives, OCR): the database is not held meanwhile.
	if err := c.Tx.Commit(); err != nil {
		return nil, err
	}
	c.Tx = nil
	results := make([]inspect.Result, len(documents))
	for i, doc := range documents {
		if len(doc.data) > inspect.MaxDocumentBytes {
			results[i] = inspect.Result{Status: "not_inspected", Reason: "size_limit", KeyContainers: core.KeyContainers(doc.data)}
		} else {
			results[i] = inspect.Isolated(doc.name, doc.data)
		}
	}
	if c.Tx, err = c.App.DB.Begin(); err != nil {
		return nil, err
	}
	var sets []core.ActiveContentSet
	var key []byte
	if ids := core.ReferencedContentSets([]core.PolicyConfig{config}); len(ids) > 0 {
		if sets, err = core.LoadContentSets(c.Tx, ids); err != nil {
			return nil, err
		}
		if key, err = core.EDMKey(c.Tx); err != nil {
			return nil, err
		}
	}
	items := []core.M{}
	matched, unread := 0, 0
	for i, doc := range documents {
		result := results[i]
		classifications := []any{}
		for _, item := range result.Classifications {
			classifications = append(classifications, item)
		}
		if result.Status == "inspected" && len(sets) > 0 {
			for _, item := range core.MatchContentSets(result.Text, key, sets) {
				classifications = append(classifications, item)
			}
		}
		keys := []any{}
		for _, kind := range result.KeyContainers {
			keys = append(keys, kind)
		}
		// The test is about the content: the place of the file (a medium, trusted or not, a site of the rule) is taken as
		// matching.
		details := core.M{"filename": doc.name, "path": doc.name, "classifications": classifications, "key_containers": keys,
			"inspection_status": result.Status, "reason": result.Reason, "removable": true, "trusted": false}
		if result.Status == "inspected" {
			details["text"] = result.Text
		} else {
			unread++
		}
		kind := config.Channel + ".inspected"
		switch config.Channel {
		case "download":
			kind = core.DownloadEvent
		case "clipboard":
			// Files stand in for text pasted into the test form, so paths and file containers are not evaluated.
			kind = core.ClipboardCopyEvent
			delete(details, "filename")
			delete(details, "path")
			delete(details, "key_containers")
		case "web":
			// A document sent through the browser is the event «web.upload» of the agent, to a site of the rule.
			kind = "web.upload"
			if site := corpusSite(&config); site != "" {
				details["domain"] = site
			}
		}
		evaluated := core.Evaluate(&config, kind, details, false)
		hit := evaluated["matched"] == true
		if hit {
			matched++
		}
		found := []core.M{}
		for _, item := range classifications {
			if m, ok := item.(core.M); ok {
				found = append(found, m)
			}
		}
		items = append(items, core.M{"filename": doc.name, "matched": hit, "status": result.Status, "reason": strings.TrimSpace(result.Reason),
			"format": result.Format, "classifications": found, "evaluation": evaluated["evaluation_status"]})
	}
	if err := c.Audit(c.User.Username, "policy.corpus_tested", config.Name, core.M{"documents": len(documents), "matched": matched}); err != nil {
		return nil, err
	}
	return core.M{"documents": len(documents), "matched": matched, "not_matched": len(documents) - matched, "unread": unread, "items": items,
		"note": "Документы не сохраняются. Расположение файла (носитель, доверенный или нет) в тесте считается подходящим: проверяется содержимое."}, nil
}
