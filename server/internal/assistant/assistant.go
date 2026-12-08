// Package assistant provides read-only analysis of the DLP installation and its incidents.
package assistant

import (
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"universitydlp/internal/core"
)

type analyzeRequest struct {
	Question   string `json:"question"`
	Language   string `json:"language"`
	IncidentID string `json:"incident_id"`
	Focus      string `json:"focus"`
}

type source struct {
	ID     string `json:"id"`
	Number string `json:"number"`
}

type coverage struct {
	Incidents int64 `json:"incidents"`
	Endpoints int64 `json:"endpoints"`
	Policies  int64 `json:"policies"`
}

type analysis struct {
	Answer      string   `json:"answer"`
	Mode        string   `json:"mode"`
	ModelStatus string   `json:"model_status"`
	Coverage    coverage `json:"coverage"`
	Sources     []source `json:"sources"`
}

type providerStatus struct {
	ModelStatus string `json:"model_status"`
	Model       string `json:"model,omitempty"`
	Provider    string `json:"provider,omitempty"`
}

func init() {
	core.RegisterModule(core.Module{Name: "assistant", Routes: register})
}

func register(app *core.App) {
	config := Config{
		BaseURL: strings.TrimSpace(os.Getenv("DLP_ASSISTANT_BASE_URL")),
		Model:   strings.TrimSpace(os.Getenv("DLP_ASSISTANT_MODEL")),
		APIKey:  os.Getenv("DLP_ASSISTANT_API_KEY"),
	}
	var err error
	if value := strings.TrimSpace(os.Getenv("DLP_ASSISTANT_TIMEOUT")); value != "" {
		config.Timeout, err = time.ParseDuration(value)
	}
	if value := strings.TrimSpace(os.Getenv("DLP_ASSISTANT_ALLOW_REMOTE_HTTPS")); err == nil && value != "" {
		config.AllowRemoteHTTPS, err = strconv.ParseBool(value)
	}
	status := providerStatus{ModelStatus: "unconfigured"}
	var model *Provider
	if err == nil {
		model, err = NewProvider(config)
	}
	if err != nil {
		app.Log.Warn("assistant model configuration is invalid")
		status.ModelStatus = "unavailable"
	}
	analysisStatus := status.ModelStatus
	if model != nil {
		analysisStatus = "ready"
		status = providerStatus{ModelStatus: "configured", Model: model.model, Provider: "local"}
		if config.AllowRemoteHTTPS {
			status.Provider = "remote"
		}
	}
	// Analysis and connection checks use the same inference capacity.
	slots := make(chan struct{}, 2)
	app.Route("GET /api/v1/assistant/status", core.Permission("read"), func(*core.Ctx) (any, error) {
		return status, nil
	})
	app.Route("POST /api/v1/assistant/test", core.Permission("read"), testConnection(model, status, slots))
	app.Route("POST /api/v1/assistant/analyze", core.Permission("read"), analyze(model, analysisStatus, slots))
}

func testConnection(model *Provider, status providerStatus, slots chan struct{}) core.Handler {
	return func(c *core.Ctx) (any, error) {
		if len(c.Body) != 0 {
			return nil, core.Fail(http.StatusBadRequest, "Отправьте запрос без тела.")
		}
		if model == nil {
			return status, nil
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			return nil, core.Fail(http.StatusTooManyRequests, "Ассистент занят. Повторите запрос позже.")
		}
		if err := c.FinishTransaction(); err != nil {
			return nil, err
		}
		result := status
		if err := model.checkConnection(c.R.Context()); err == nil {
			result.ModelStatus = "ready"
			return result, nil
		}
		if c.R.Context().Err() != nil {
			return nil, core.Fail(http.StatusRequestTimeout, "Запрос отменён")
		}
		c.App.Log.Warn("assistant model connection check failed", "id", c.ID)
		result.ModelStatus = "unavailable"
		return result, nil
	}
}

func analyze(model *Provider, status string, slots chan struct{}) core.Handler {
	return func(c *core.Ctx) (any, error) {
		if len(c.Body) > 16<<10 {
			return nil, core.Fail(http.StatusRequestEntityTooLarge, "Запрос превышает 16 KiB")
		}
		var request analyzeRequest
		if err := c.Bind(&request); err != nil {
			return nil, err
		}
		request.Question = strings.TrimSpace(request.Question)
		if request.Language == "" {
			request.Language = "ru"
		}
		var check core.Check
		check.Len("question", request.Question, 1, 2000)
		check.OneOf("language", request.Language, "ru", "kk", "en")
		check.OneOf("focus", request.Focus, "", "overview", "priority", "trends")
		if request.IncidentID != "" {
			check.That(core.IsUUID(request.IncidentID), "incident_id", "Недопустимый идентификатор инцидента")
		}
		if err := check.Err(); err != nil {
			return nil, err
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			return nil, core.Fail(http.StatusTooManyRequests, "Ассистент занят. Повторите запрос позже.")
		}
		snapshot, err := LoadContext(c.App, c.Tx, request.IncidentID)
		if err != nil {
			return nil, err
		}
		response := analysis{
			Mode: "local", ModelStatus: status,
			Coverage: coverage{Incidents: snapshot.Incidents.Total, Endpoints: total(snapshot.Project.Endpoints), Policies: total(snapshot.Project.Policies)},
			Sources:  incidentSources(snapshot),
		}
		if model != nil {
			if err := c.FinishTransaction(); err != nil {
				return nil, err
			}
			answer, err := model.Generate(c.R.Context(), request.Language, request.Question, snapshot)
			if err == nil {
				response.Answer, response.Mode = answer, "ai"
				return response, nil
			}
			if c.R.Context().Err() != nil {
				return nil, core.Fail(http.StatusRequestTimeout, "Запрос отменён")
			}
			c.App.Log.Warn("assistant model did not return an answer", "id", c.ID)
			response.ModelStatus = "unavailable"
		}
		response.Answer = localAnalysis(snapshot, request.Language, request.Focus)
		return response, nil
	}
}

func total(counts map[string]int64) int64 {
	var sum int64
	for _, n := range counts {
		sum += n
	}
	return sum
}

func incidentSources(snapshot Snapshot) []source {
	sources := []source{}
	incidents := snapshot.Incidents.Priority
	if snapshot.Incident != nil {
		incidents = []IncidentContext{*snapshot.Incident}
	}
	for _, incident := range incidents {
		if incident.ID != "" {
			label := incident.Number
			if label == "" {
				label = incident.ID
			}
			sources = append(sources, source{ID: incident.ID, Number: label})
		}
	}
	return sources
}
