package enterprise

import (
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"universitydlp/internal/core"
	"universitydlp/internal/cryptomod"
)

// An agent release is a package with a manifest {version, sha256, size, platform, ...} signed by the
// release key (ECDSA P-256 over the canonical JSON of the manifest). The server checks the signature
// against DLP_RELEASE_PUBLIC_KEY when the release is uploaded; every agent checks it again before installing.
//
// The rollout goes by stages (AG-07): the officer names the device groups a release is offered to and widens the
// list; the agents report what became of the update, and a rollout that fails on failure_threshold computers is
// stopped by the server itself (core.RecordUpdateReport) until the officer starts it again.

const releaseLimit = 96 << 20

// defaultFailureThreshold is how many computers with a failed or rolled back update stop a rollout, until the
// officer sets another number for the release.
const defaultFailureThreshold = 3

// A release without its package: the package is read only when it is sent to an agent.
const releaseColumns = "SELECT id, version, sha256, manifest, signature, enabled, rollout_groups, failure_threshold, paused_at FROM agent_releases"

// releases lists the releases with the state of their rollout: how many computers a release is meant for, how many
// run it, and on which the update failed or was rolled back.
func releases(c *core.Ctx) (any, error) {
	rows, err := core.Select[core.AgentRelease](c.Tx, releaseColumns)
	if err != nil {
		return nil, err
	}
	// The computers a rollout can reach: registered and not switched off.
	endpoints, err := core.LoadEndpoints(c.Tx, "WHERE registered=? AND enabled=?", true, true)
	if err != nil {
		return nil, err
	}
	known := map[string]*core.Endpoint{}
	for i := range endpoints {
		known[endpoints[i].ID] = &endpoints[i]
	}
	reports, err := core.Select[core.UpdateReport](c.Tx, "SELECT * FROM agent_update_reports WHERE status IN ('failed','rolled_back') ORDER BY reported_at DESC")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range rows {
		row := &rows[i]
		inScope, installed := 0, 0
		for j := range endpoints {
			if scoped(row, &endpoints[j]) {
				inScope++
				if endpoints[j].AgentVersion == row.Version {
					installed++
				}
			}
		}
		failed, rolledBack := 0, 0
		problems := []core.M{}
		for _, report := range reports {
			endpoint := known[report.EndpointID]
			// A computer that runs the release after all is no failure any more.
			if report.ReleaseID != row.ID || endpoint == nil || endpoint.AgentVersion == row.Version {
				continue
			}
			if report.Status == "rolled_back" {
				rolledBack++
			} else {
				failed++
			}
			if len(problems) < 50 {
				problems = append(problems, core.M{"endpoint_id": endpoint.ID, "hostname": endpoint.Hostname, "status": report.Status, "message": report.Message, "reported_at": report.ReportedAt})
			}
		}
		out = append(out, core.M{"id": row.ID, "version": row.Version, "sha256": row.SHA256, "manifest": row.Manifest, "signature": row.Signature, "enabled": row.Enabled,
			"groups": row.Groups.Strings(), "failure_threshold": row.FailureThreshold, "paused_at": row.PausedAt,
			"rollout": core.M{"in_scope": inScope, "installed": installed, "failed": failed, "rolled_back": rolledBack}, "problems": problems})
	}
	return out, nil
}

var releaseVersionShape = regexp.MustCompile(`^\p{Nd}+\.\p{Nd}+\.\p{Nd}+$`)

// verifiedManifest returns the manifest when it is signed by the trusted key and describes exactly this package.
func verifiedManifest(public, manifest, signature string, data []byte) (core.M, bool) {
	decoder := json.NewDecoder(strings.NewReader(manifest))
	decoder.UseNumber() // the signature covers numbers exactly as they are written
	var payload core.M
	if err := decoder.Decode(&payload); err != nil {
		return nil, false
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, false // text after the manifest
	}
	block, _ := pem.Decode([]byte(public))
	if block == nil {
		return nil, false
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, false
	}
	if !cryptomod.Current().AcceptsPublicKey(parsed) {
		return nil, false
	}
	// The standard decoder skips line breaks; a signature is one unbroken base64 value.
	if strings.ContainsAny(signature, "\r\n") {
		return nil, false
	}
	encoded, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return nil, false
	}
	if !cryptomod.Current().Verify(parsed, cryptomod.Sum(core.Canonical(payload)), encoded) {
		return nil, false
	}
	version, _ := payload["version"].(string)
	digest, _ := payload["sha256"].(string)
	size, _ := payload["size"].(json.Number)
	declared, err := size.Float64()
	actual := cryptomod.Sum(data)
	if !releaseVersionShape.MatchString(version) || payload["platform"] != "win-x64" || digest != hex.EncodeToString(actual[:]) || err != nil || declared != float64(len(data)) {
		return nil, false
	}
	return payload, true
}

func uploadRelease(c *core.Ctx) (any, error) {
	_, data, err := upload(c, releaseLimit)
	if err != nil {
		return nil, err
	}
	manifest, signature := c.R.PostFormValue("manifest"), c.R.PostFormValue("signature")
	var v core.Check
	v.That(manifest != "", "manifest", "Поле обязательно")
	v.That(signature != "", "signature", "Поле обязательно")
	if err := v.Err(); err != nil {
		return nil, err
	}
	public := os.Getenv("DLP_RELEASE_PUBLIC_KEY")
	if public == "" {
		return nil, core.Fail(http.StatusConflict, "Настройте доверенный DLP_RELEASE_PUBLIC_KEY (ECDSA P-256 PEM)")
	}
	if len(data) == 0 || len(data) > releaseLimit {
		// The wording of the status since RFC 9110, as release 0.5.0 answered.
		return nil, core.Fail(http.StatusRequestEntityTooLarge, "Content Too Large")
	}
	payload, ok := verifiedManifest(public, manifest, signature, data)
	if !ok {
		return nil, core.Fail(http.StatusUnprocessableEntity, "Подпись, версия, размер или хеш релиза не прошли проверку")
	}
	version, digest := payload["version"].(string), payload["sha256"].(string)
	known, err := core.Scalar[string](c.Tx, "SELECT id FROM agent_releases WHERE version=?", version)
	if err != nil {
		return nil, err
	}
	if known != "" {
		return nil, core.Fail(http.StatusConflict, "Версия уже существует")
	}
	release := core.AgentRelease{ID: core.UID(), Version: version, SHA256: digest, Manifest: core.ToJSON(payload), Signature: signature, Package: data,
		Groups: core.ToJSON([]string{}), FailureThreshold: defaultFailureThreshold}
	if err := core.Insert(c.Tx, "agent_releases", &release); err != nil {
		return nil, err
	}
	if err := core.NoteVersion(c.Tx, version); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "release.uploaded", release.ID, core.M{"version": version, "sha256": digest}); err != nil {
		return nil, err
	}
	return core.Created(core.M{"id": release.ID}), nil
}

// publishRelease changes the rollout of a release: starts or stops it, names the device groups it is offered to
// (an empty list is every computer) and sets how many failing computers stop it. Only what is sent is changed.
func publishRelease(c *core.Ctx) (any, error) {
	var body struct {
		Enabled          *bool     `json:"enabled"`
		Groups           *[]string `json:"groups"`
		FailureThreshold *int      `json:"failure_threshold"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.That(body.Enabled != nil || body.Groups != nil || body.FailureThreshold != nil, "enabled", "Поле обязательно")
	if body.Groups != nil {
		v.Max("groups", len(*body.Groups), 100)
	}
	if body.FailureThreshold != nil {
		v.Range("failure_threshold", *body.FailureThreshold, 1, 1000)
	}
	if err := v.Err(); err != nil {
		return nil, err
	}
	t := c.Tx
	release, err := core.Get[core.AgentRelease](t, releaseColumns+" WHERE id=?"+t.ForUpdate(), c.Param("release_id"))
	if err != nil {
		return nil, err
	}
	if release == nil {
		return nil, core.NotFound()
	}
	changes := core.M{}
	if body.Groups != nil {
		existing, err := core.Column[string](t, "SELECT name FROM endpoint_groups")
		if err != nil {
			return nil, err
		}
		groups := []string{}
		for _, name := range *body.Groups {
			// A misspelt group would quietly offer the release to nobody.
			if !slices.Contains(existing, name) {
				return nil, core.Invalid("groups", "В списке есть неизвестная группа устройств")
			}
			if !slices.Contains(groups, name) {
				groups = append(groups, name)
			}
		}
		release.Groups, changes["groups"] = core.ToJSON(groups), groups
	}
	if body.FailureThreshold != nil {
		release.FailureThreshold, changes["failure_threshold"] = *body.FailureThreshold, *body.FailureThreshold
	}
	if body.Enabled != nil {
		// A rollout that starts forgets the failures of its earlier run: they are counted anew, and the computers
		// that rolled the release back are offered it once more. Whatever the officer decides, a pause made by the
		// server is over.
		if *body.Enabled && !release.Enabled {
			if _, err := t.Exec("DELETE FROM agent_update_reports WHERE release_id=? AND status IN ('failed','rolled_back')", release.ID); err != nil {
				return nil, err
			}
		}
		release.Enabled, release.PausedAt, changes["enabled"] = *body.Enabled, "", *body.Enabled
	}
	if _, err := t.Exec("UPDATE agent_releases SET enabled=?, rollout_groups=?, failure_threshold=?, paused_at=? WHERE id=?",
		release.Enabled, release.Groups, release.FailureThreshold, release.PausedAt, release.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "release.rollout_changed", release.ID, changes); err != nil {
		return nil, err
	}
	return core.M{"ok": true}, nil
}

// unset is how a manifest leaves a restriction out: no key, null, "", 0, false, [] or {}.
func unset(value any) bool {
	switch v := value.(type) {
	case nil:
		return true
	case bool:
		return !v
	case float64:
		return v == 0
	case string:
		return v == ""
	case []any:
		return len(v) == 0
	case map[string]any:
		return len(v) == 0
	}
	return false
}

// scoped reports whether a release is meant for the device. The signed manifest may limit it to listed devices and
// to one group (the primary group label of the device); within that the officer names the device groups of the
// current stage of the rollout, any of which admits the device.
func scoped(release *core.AgentRelease, endpoint *core.Endpoint) bool {
	if !meantFor(release, endpoint) {
		return false
	}
	groups := release.Groups.Strings()
	return len(groups) == 0 || slices.ContainsFunc(groups, endpoint.InGroup)
}

// meantFor reports whether the signed manifest admits the device.
func meantFor(release *core.AgentRelease, endpoint *core.Endpoint) bool {
	manifest := release.Manifest.Map()
	if ids := manifest["endpoint_ids"]; !unset(ids) {
		if list, _ := ids.([]any); !slices.Contains(list, any(endpoint.ID)) {
			return false
		}
	}
	if group := manifest["group"]; !unset(group) && group != endpoint.Group {
		return false
	}
	return true
}

// assigned reports whether a release is rolled out to the device now. An agent that must be updated before it can carry
// out the order to remove it does not wait for the stage of its group: the stages guard computers that stay protected.
func assigned(release *core.AgentRelease, endpoint *core.Endpoint) bool {
	if !release.Enabled {
		return false
	}
	return scoped(release, endpoint) ||
		endpoint.RemovalNeedsUpdate(time.Now()) && core.CompareVersions(release.Version, core.RemovalSince) >= 0 && meantFor(release, endpoint)
}

// agentUpdate offers an agent the highest release assigned to its device that is newer than what it
// runs; a release that allows a downgrade is offered to any other version.
func agentUpdate(c *core.Ctx) (any, error) {
	rows, err := core.Select[core.AgentRelease](c.Tx, releaseColumns+" WHERE enabled=?", true)
	if err != nil {
		return nil, err
	}
	// A release that did not start on this computer and was rolled back is not offered to it again: it would fail
	// the same way. When the officer starts the rollout anew, it is.
	var rolledBack []string
	if len(rows) > 0 {
		if rolledBack, err = core.Column[string](c.Tx, "SELECT release_id FROM agent_update_reports WHERE endpoint_id=? AND status='rolled_back'", c.Endpoint.ID); err != nil {
			return nil, err
		}
	}
	running := c.Endpoint.AgentVersion
	var offer *core.AgentRelease
	for i := range rows {
		release := &rows[i]
		if slices.Contains(rolledBack, release.ID) {
			continue
		}
		newer := core.CompareVersions(release.Version, running) > 0
		downgrade := release.Manifest.Map()["allow_downgrade"] == true && release.Version != running
		if assigned(release, c.Endpoint) && (newer || downgrade) && (offer == nil || core.CompareVersions(release.Version, offer.Version) > 0) {
			offer = release
		}
	}
	if offer == nil {
		return core.M{"update": nil}, nil
	}
	return core.M{"update": core.M{
		"id":            offer.ID,
		"manifest_json": string(core.Canonical(offer.Manifest)),
		"signature":     offer.Signature,
		"package_url":   "api/v1/agents/update/" + offer.ID + "/package",
	}}, nil
}

func agentPackage(c *core.Ctx) (any, error) {
	release, err := core.Get[core.AgentRelease](c.Tx, releaseColumns+" WHERE id=?", c.Param("release_id"))
	if err != nil {
		return nil, err
	}
	if release == nil || !assigned(release, c.Endpoint) {
		return nil, core.NotFound()
	}
	// The package is read only for a device the release is meant for.
	content, err := core.Scalar[[]byte](c.Tx, "SELECT package FROM agent_releases WHERE id=?", release.ID)
	if err != nil {
		return nil, err
	}
	return &core.Response{Raw: content, ContentType: "application/octet-stream", Headers: map[string]string{"X-Content-SHA256": release.SHA256}}, nil
}
