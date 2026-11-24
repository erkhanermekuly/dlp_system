package recorder

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// StatusError is an answer of the server outside 2xx.
type StatusError struct {
	Code int
	Body string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("server answered %d %s", e.Code, http.StatusText(e.Code))
}

// StatusOf gives the HTTP status of an error, 0 when the server was not reached.
func StatusOf(err error) int {
	var status *StatusError
	if errors.As(err, &status) {
		return status.Code
	}
	return 0
}

// CheckServer accepts https:// addresses, and plain http:// only for this very machine: the token travels with every request.
func CheckServer(server string) error {
	address, err := url.Parse(server)
	if err != nil || address.Host == "" {
		return errors.New("the server address is not a URL")
	}
	host := strings.ToLower(address.Hostname())
	if address.Scheme == "https" || (address.Scheme == "http" && (host == "127.0.0.1" || host == "localhost" || host == "::1")) {
		return nil
	}
	return errors.New("HTTPS required")
}

// Client speaks the agent protocol of the DLP server on behalf of the registered device.
type Client struct {
	base  string
	token string
	http  *http.Client
}

// NewClient prepares requests to the server. caFile, when given, adds a certificate authority of the university
// to the system ones; certificate checks are never switched off.
func NewClient(server, token, caFile string) (*Client, error) {
	if err := CheckServer(server); err != nil {
		return nil, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, err
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("%s holds no PEM certificate", caFile)
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	return &Client{
		base:  strings.TrimRight(server, "/"),
		token: token,
		http: &http.Client{Timeout: 30 * time.Second, Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }},
	}, nil
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, out any) error {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	request, err := http.NewRequestWithContext(ctx, method, c.base+path, reader)
	if err != nil {
		return err
	}
	request.Header.Set("User-Agent", "dlp-session-recorder/"+Version)
	request.Header.Set("Accept", "application/json")
	if body != nil {
		request.Header.Set("Content-Type", "application/json")
	}
	if c.token != "" {
		request.Header.Set("Authorization", "Bearer "+c.token)
	}
	response, err := c.http.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	answer, err := io.ReadAll(io.LimitReader(response.Body, 1<<20))
	if err != nil {
		return err
	}
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return &StatusError{Code: response.StatusCode, Body: string(answer)}
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(answer, out); err != nil {
		return fmt.Errorf("the answer of the server is not JSON: %w", err)
	}
	return nil
}

func (c *Client) post(ctx context.Context, path string, payload, out any) error {
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	return c.do(ctx, http.MethodPost, path, body, out)
}

// Enrollment is the answer of POST /api/v1/agents/enroll.
type Enrollment struct {
	EndpointID  string `json:"endpoint_id"`
	AgentToken  string `json:"agent_token"`
	PollSeconds int    `json:"poll_seconds"`
}

// Enroll registers this server with a one-time token. agentKey is the device's own secret: a repeated request with
// the same token and key (the first answer was lost) gets the same registration back.
func (c *Client) Enroll(ctx context.Context, token, hostname, osName, agentKey string) (*Enrollment, error) {
	var out Enrollment
	err := c.post(ctx, "/api/v1/agents/enroll", map[string]string{
		"token": token, "hostname": hostname, "os": osName, "agent_version": Version, "agent_key": agentKey,
	}, &out)
	if err != nil {
		return nil, err
	}
	if out.EndpointID == "" || out.AgentToken == "" {
		return nil, errors.New("the enrollment answer has no endpoint_id or agent_token")
	}
	return &out, nil
}

// Heartbeat tells the server the recorder is alive and can record terminals. It returns the poll interval.
func (c *Client) Heartbeat(ctx context.Context) (int, error) {
	var out struct {
		PollSeconds int `json:"poll_seconds"`
	}
	err := c.post(ctx, "/api/v1/agents/heartbeat", map[string]any{
		"username": "", "agent_version": Version, "capabilities": []string{Capability},
	}, &out)
	return out.PollSeconds, err
}

// Policy reads the "sessions" field of the device's settings; the rest of the answer belongs to the Windows agent.
// A missing field (a server without session recording) counts as null.
func (c *Client) Policy(ctx context.Context) (*Sessions, error) {
	var out struct {
		Sessions *Sessions `json:"sessions"`
	}
	if err := c.do(ctx, http.MethodGet, "/api/v1/agents/policy", nil, &out); err != nil {
		return nil, err
	}
	if s := out.Sessions; s != nil && s.Scope != "all" && s.Scope != "privileged" {
		return nil, fmt.Errorf("unknown sessions scope %q", s.Scope)
	}
	return out.Sessions, nil
}

// SessionReport is one entry of POST /api/v1/agents/sessions.
type SessionReport struct {
	ID            string `json:"id"`
	Username      string `json:"username"`
	Protocol      string `json:"protocol"`
	ClientAddress string `json:"client_address"`
	ClientName    string `json:"client_name"`
	StartedAt     string `json:"started_at"`
	EndedAt       string `json:"ended_at"`
	EndReason     string `json:"end_reason"`
	// Unrecorded is set for a login that PAM reported and no wrapper joined, so nothing of it is recorded:
	// "no_recorder" (the wrapper should have started and did not), "own_command", "no_shell" (see Message.Reason).
	Unrecorded string `json:"unrecorded,omitempty"`
	Detail     string `json:"detail,omitempty"`  // the ForceCommand or the shell of own_command and no_shell
	Command    string `json:"command,omitempty"` // what the client asked to run; "" for an interactive login
	Terminal   bool   `json:"terminal"`          // the login had a terminal
}

// MaxReports is how many sessions one request may carry.
const MaxReports = 50

// ReportSessions sends 1…50 sessions and returns those the server refused to have recorded.
func (c *Client) ReportSessions(ctx context.Context, reports []SessionReport) ([]string, error) {
	if len(reports) == 0 || len(reports) > MaxReports {
		return nil, errors.New("a report carries 1 to 50 sessions")
	}
	var out struct {
		Accepted *int     `json:"accepted"`
		Refused  []string `json:"refused"`
	}
	if err := c.post(ctx, "/api/v1/agents/sessions", map[string]any{"sessions": reports}, &out); err != nil {
		return nil, err
	}
	if out.Accepted == nil {
		return nil, errors.New("the answer has no accepted count")
	}
	return out.Refused, nil
}

// PartOutcome is what became of a part sent to the server.
type PartOutcome int

const (
	PartStored   PartOutcome = iota // stored, or known already (duplicate)
	PartGone                        // 409: the session is unknown or must not be recorded
	PartRejected                    // 400, 413, 422: the server will never take this part as it is
)

// SendPart posts one encoded part. Errors are left for the caller to retry: network, 5xx, 401, 429.
func (c *Client) SendPart(ctx context.Context, body []byte) (PartOutcome, error) {
	var out struct {
		Stored    bool `json:"stored"`
		Duplicate bool `json:"duplicate"`
	}
	err := c.do(ctx, http.MethodPost, "/api/v1/agents/session-terminal", body, &out)
	switch status := StatusOf(err); {
	case err == nil && (out.Stored || out.Duplicate):
		return PartStored, nil
	case err == nil:
		return 0, errors.New("the answer neither stored nor duplicate")
	case status == http.StatusConflict:
		return PartGone, nil
	case status == http.StatusBadRequest || status == http.StatusRequestEntityTooLarge || status == http.StatusUnprocessableEntity:
		return PartRejected, nil
	}
	return 0, err
}
