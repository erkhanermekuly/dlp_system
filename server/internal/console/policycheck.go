package console

import (
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"strings"
	"time"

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
	exceptions := make([]string, len(config.Exceptions))
	for i, exception := range config.Exceptions {
		exceptions[i] = strings.ToLower(exception)
	}
	for _, domain := range domains {
		spared := core.OnDomains(domain, exceptions)
		for _, exception := range exceptions {
			spared = spared || exception != "" && !strings.HasPrefix(exception, "@") && strings.Contains(domain, exception)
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

type corpusExpectation struct {
	match *bool
	scan  bool
}

func corpusExpectations(values []string, count int) ([]corpusExpectation, error) {
	expectations := make([]corpusExpectation, count)
	if len(values) == 0 {
		return expectations, nil
	}
	badFormat := core.Invalid("expectations", "Ожидания должны быть массивом объектов с логическими полями match и scan")
	var entries []map[string]json.RawMessage
	if len(values) != 1 || json.Unmarshal([]byte(values[0]), &entries) != nil || entries == nil {
		return nil, badFormat
	}
	if len(entries) != count {
		return nil, core.Invalid("expectations", "Число ожиданий должно совпадать с числом документов")
	}
	for i, entry := range entries {
		if entry == nil {
			return nil, badFormat
		}
		for field, value := range entry {
			var label *bool
			if err := json.Unmarshal(value, &label); err != nil || label == nil {
				return nil, badFormat
			}
			switch field {
			case "match":
				expectations[i].match = label
			case "scan":
				expectations[i].scan = *label
			default:
				return nil, badFormat
			}
		}
	}
	return expectations, nil
}

type corpusQuality struct {
	Labeled              int      `json:"labeled"`
	TruePositives        int      `json:"true_positives"`
	FalsePositives       int      `json:"false_positives"`
	TrueNegatives        int      `json:"true_negatives"`
	FalseNegatives       int      `json:"false_negatives"`
	Inconclusive         int      `json:"inconclusive"`
	RecallPercent        *float64 `json:"recall_percent"`
	FalsePositivePercent *float64 `json:"false_positive_percent"`
}

func (q *corpusQuality) record(expected *bool, matched, timedOut bool) {
	if expected == nil {
		return
	}
	q.Labeled++
	switch {
	case timedOut:
		q.Inconclusive++
	case *expected && matched:
		q.TruePositives++
	case *expected:
		q.FalseNegatives++
	case matched:
		q.FalsePositives++
	default:
		q.TrueNegatives++
	}
}

func corpusPercent(numerator, denominator int) *float64 {
	if denominator == 0 {
		return nil
	}
	percent := 100 * float64(numerator) / float64(denominator)
	return &percent
}

func (q *corpusQuality) percentages() {
	q.RecallPercent = corpusPercent(q.TruePositives, q.TruePositives+q.FalseNegatives)
	q.FalsePositivePercent = corpusPercent(q.FalsePositives, q.FalsePositives+q.TrueNegatives)
}

type corpusScanQuality struct {
	Total       int      `json:"total"`
	Read        int      `json:"read"`
	Unread      int      `json:"unread"`
	ReadPercent *float64 `json:"read_percent"`
}

type corpusComparison struct {
	Version       int           `json:"version"`
	Matched       int           `json:"matched"`
	Quality       corpusQuality `json:"quality"`
	GainedMatches int           `json:"gained_matches"`
	LostMatches   int           `json:"lost_matches"`
}

func corpusPublication(t *core.Tx, id string) (*core.Publication, error) {
	if id == "" {
		return nil, nil
	}
	policy, err := core.Get[core.Policy](t, "SELECT * FROM policies WHERE id=?", id)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, core.NotFound()
	}
	return core.Get[core.Publication](t, "SELECT * FROM policy_publications WHERE policy_id=? AND enabled=?", id, true)
}

func evaluateCorpusPolicy(config *core.PolicyConfig, common core.M) (bool, string) {
	details := maps.Clone(common)
	if config.Location == "cloud" {
		details["cloud_sync"] = true
	}
	kind := config.Channel + ".inspected"
	switch config.Channel {
	case "download":
		kind = core.DownloadEvent
	case "clipboard":
		// Files stand in for pasted text, so paths and file containers are not evaluated.
		kind = core.ClipboardCopyEvent
		delete(details, "filename")
		delete(details, "path")
		delete(details, "key_containers")
	case "web":
		kind = "web.upload"
		if site := corpusSite(config); site != "" {
			details["domain"] = site
		}
	}
	evaluated := core.Evaluate(config, kind, details, false)
	status, _ := evaluated["evaluation_status"].(string)
	return evaluated["matched"] == true, status
}

// corpusTest evaluates the draft and the effective publication against the same temporary documents (PL-06).
func corpusTest(c *core.Ctx) (any, error) {
	err := c.R.ParseMultipartForm(32 << 20)
	if c.R.MultipartForm != nil {
		defer func() { _ = c.R.MultipartForm.RemoveAll() }()
	}
	if err != nil || c.R.MultipartForm == nil {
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
	expectations, err := corpusExpectations(c.R.MultipartForm.Value["expectations"], len(files))
	if err != nil {
		return nil, err
	}
	publication, err := corpusPublication(c.Tx, c.R.FormValue("policy_id"))
	if err != nil {
		return nil, err
	}
	configs := []core.PolicyConfig{config}
	var published core.PolicyConfig
	var comparison *corpusComparison
	if publication != nil {
		published = core.ParsePolicy(publication.Config)
		if core.InEffect(&published, time.Now()) {
			configs = append(configs, published)
			comparison = &corpusComparison{Version: publication.Version}
		}
	}
	var sets []core.ActiveContentSet
	var key []byte
	if ids := core.ReferencedContentSets(configs); len(ids) > 0 {
		if sets, err = core.LoadContentSets(c.Tx, ids); err != nil {
			return nil, err
		}
		if key, err = core.EDMKey(c.Tx); err != nil {
			return nil, err
		}
	}
	// Archives, OCR and content-set matching may take time. No database connection is held during that work.
	if err := c.FinishTransaction(); err != nil {
		return nil, err
	}
	items := make([]core.M, 0, len(files))
	matched, unread, inconclusive := 0, 0, 0
	var quality corpusQuality
	var scans corpusScanQuality
	ctx := c.R.Context()
	for i, header := range files {
		if ctx.Err() != nil {
			return nil, core.Fail(http.StatusRequestTimeout, "Запрос отменён")
		}
		file, err := header.Open()
		if err != nil {
			return nil, core.Fail(http.StatusBadRequest, "Не удалось прочитать файл")
		}
		data, err := io.ReadAll(io.LimitReader(file, inspect.MaxDocumentBytes+1))
		file.Close()
		if err != nil {
			return nil, core.Fail(http.StatusBadRequest, "Не удалось прочитать файл")
		}
		if ctx.Err() != nil {
			return nil, core.Fail(http.StatusRequestTimeout, "Запрос отменён")
		}
		name := core.Truncate(header.Filename, 200)
		var result inspect.Result
		if len(data) > inspect.MaxDocumentBytes {
			result = inspect.Result{Status: "not_inspected", Reason: "size_limit", KeyContainers: core.KeyContainers(data)}
		} else {
			result = inspect.Isolated(name, data)
		}
		inspected := result.Status == "inspected"
		found := append(make([]core.M, 0, len(result.Classifications)), result.Classifications...)
		if inspected {
			found = append(found, core.MatchContentSets(result.Text, key, sets)...)
		} else {
			unread++
		}
		classifications := make([]any, 0, len(found))
		for _, value := range found {
			classifications = append(classifications, value)
		}
		keys := make([]any, 0, len(result.KeyContainers))
		for _, kind := range result.KeyContainers {
			keys = append(keys, kind)
		}
		details := core.M{"filename": name, "path": name, "classifications": classifications, "key_containers": keys,
			"inspection_status": result.Status, "reason": result.Reason, "removable": true, "trusted": false}
		if inspected {
			details["text"] = result.Text
		}
		expected := expectations[i]
		if expected.scan {
			scans.Total++
			if inspected && result.OCR && !result.Partial {
				scans.Read++
			} else {
				scans.Unread++
			}
		}
		hit, status := evaluateCorpusPolicy(&config, details)
		// A parser failure still produces a rule verdict, including for rules that match unread files.
		timedOut := status == "timeout"
		quality.record(expected.match, hit, timedOut)
		if timedOut {
			inconclusive++
		}
		if hit {
			matched++
		}
		item := core.M{"filename": name, "matched": hit, "status": result.Status, "reason": strings.TrimSpace(result.Reason),
			"format": result.Format, "classifications": found, "evaluation": status, "inconclusive": timedOut,
			"scan": expected.scan, "ocr": result.OCR, "partial": result.Partial}
		if expected.match != nil {
			item["expected_match"] = *expected.match
		}
		if comparison != nil {
			publishedHit, publishedStatus := evaluateCorpusPolicy(&published, details)
			publishedTimedOut := publishedStatus == "timeout"
			item["published_matched"], item["published_evaluation"] = publishedHit, publishedStatus
			item["published_inconclusive"] = publishedTimedOut
			comparison.Quality.record(expected.match, publishedHit, publishedTimedOut)
			if publishedHit {
				comparison.Matched++
			}
			if !timedOut && !publishedTimedOut {
				switch {
				case hit && !publishedHit:
					comparison.GainedMatches++
				case !hit && publishedHit:
					comparison.LostMatches++
				}
			}
		}
		items = append(items, item)
	}
	if ctx.Err() != nil {
		return nil, core.Fail(http.StatusRequestTimeout, "Запрос отменён")
	}
	if c.Tx, err = c.App.DB.Begin(); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "policy.corpus_tested", config.Name, core.M{"documents": len(files), "matched": matched}); err != nil {
		return nil, err
	}
	quality.percentages()
	scans.ReadPercent = corpusPercent(scans.Read, scans.Total)
	answer := core.M{"documents": len(files), "matched": matched, "not_matched": len(files) - matched, "unread": unread, "inconclusive": inconclusive, "items": items,
		"quality": quality, "scan_quality": scans,
		"note": "Документы не сохраняются. Расположение файла (носитель, доверенный или нет) в тесте считается подходящим: проверяется содержимое."}
	if comparison != nil {
		comparison.Quality.percentages()
		answer["comparison"] = comparison
	}
	return answer, nil
}
