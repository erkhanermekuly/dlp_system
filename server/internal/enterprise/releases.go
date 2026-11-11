package enterprise

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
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

	"universitydlp/internal/core"
)

// An agent release is a package with a manifest {version, sha256, size, platform, ...} signed by the
// release key (ECDSA P-256 over the canonical JSON of the manifest). The server checks the signature
// against DLP_RELEASE_PUBLIC_KEY when the release is uploaded; every agent checks it again before installing.

const releaseLimit = 96 << 20

// A release without its package: the package is read only when it is sent to an agent.
const releaseColumns = "SELECT id, version, sha256, manifest, signature, enabled FROM agent_releases"

func releases(c *core.Ctx) (any, error) {
	rows, err := core.Select[core.AgentRelease](c.Tx, releaseColumns)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, row := range rows {
		out = append(out, core.M{"id": row.ID, "version": row.Version, "sha256": row.SHA256, "manifest": row.Manifest, "signature": row.Signature, "enabled": row.Enabled})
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
	key, isECDSA := parsed.(*ecdsa.PublicKey)
	if !isECDSA || key.Curve != elliptic.P256() {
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
	signed := sha256.Sum256(core.Canonical(payload))
	if !ecdsa.VerifyASN1(key, signed[:], encoded) {
		return nil, false
	}
	version, _ := payload["version"].(string)
	digest, _ := payload["sha256"].(string)
	size, _ := payload["size"].(json.Number)
	declared, err := size.Float64()
	actual := sha256.Sum256(data)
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
	release := core.AgentRelease{ID: core.UID(), Version: version, SHA256: digest, Manifest: core.ToJSON(payload), Signature: signature, Package: data}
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

// publishRelease starts or stops the rollout of a release.
func publishRelease(c *core.Ctx) (any, error) {
	enabled, err := bindEnabled(c)
	if err != nil {
		return nil, err
	}
	changed, err := c.Tx.Exec("UPDATE agent_releases SET enabled=? WHERE id=?", enabled, c.Param("release_id"))
	if err != nil {
		return nil, err
	}
	if changed == 0 {
		return nil, core.NotFound()
	}
	if err := c.Audit(c.User.Username, "release.rollout_changed", c.Param("release_id"), core.M{"enabled": enabled}); err != nil {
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

// assigned reports whether a release is rolled out to the device: the manifest may limit it to listed
// devices and to one group (the primary group label of the device).
func assigned(release *core.AgentRelease, endpoint *core.Endpoint) bool {
	if !release.Enabled {
		return false
	}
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

// agentUpdate offers an agent the highest release assigned to its device that is newer than what it
// runs; a release that allows a downgrade is offered to any other version.
func agentUpdate(c *core.Ctx) (any, error) {
	rows, err := core.Select[core.AgentRelease](c.Tx, releaseColumns+" WHERE enabled=?", true)
	if err != nil {
		return nil, err
	}
	running := c.Endpoint.AgentVersion
	var offer *core.AgentRelease
	for i := range rows {
		release := &rows[i]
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
