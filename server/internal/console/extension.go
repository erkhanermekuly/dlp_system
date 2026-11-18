package console

import (
	"encoding/json"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"universitydlp/internal/core"
)

// The browser extension installed by group policy (ТЗ 2.1, WB-01). Chrome and Edge install an extension the policy
// «ExtensionInstallForcelist» names by its identifier and the address of its update manifest; the DLP server hands
// out both the manifest and the signed package (deployment/browser-extension/pack.mjs makes them). The browsers ask
// without signing in: the package holds no secret, only the code of the extension.

var extensionID = regexp.MustCompile(`^[a-p]{32}$`)
var extensionVersion = regexp.MustCompile(`^[0-9]+(\.[0-9]+){0,3}$`)

// extensionFolder holds university-dlp.crx and extension.json (DLP_EXTENSION_DIR, by default data/extension).
func extensionFolder() string {
	if folder := os.Getenv("DLP_EXTENSION_DIR"); folder != "" {
		return folder
	}
	return filepath.Join("data", "extension")
}

type packedExtension struct {
	ID      string `json:"id"`
	Version string `json:"version"`
}

func packed() (*packedExtension, error) {
	raw, err := os.ReadFile(filepath.Join(extensionFolder(), "extension.json"))
	if err != nil {
		return nil, core.Fail(404, "Пакет расширения не размещён на сервере: см. deployment/browser-extension")
	}
	var found packedExtension
	if json.Unmarshal(raw, &found) != nil || !extensionID.MatchString(found.ID) || !extensionVersion.MatchString(found.Version) {
		return nil, core.Fail(404, "Описание пакета расширения повреждено")
	}
	return &found, nil
}

// extensionManifest is the update manifest of the extension (the gupdate format Chromium reads).
func extensionManifest(c *core.Ctx) (any, error) {
	found, err := packed()
	if err != nil {
		return nil, err
	}
	base := strings.TrimRight(os.Getenv("DLP_PUBLIC_URL"), "/")
	if base == "" {
		scheme := "http"
		if c.R.TLS != nil || c.App.Cfg.TrustProxy && strings.EqualFold(c.R.Header.Get("X-Forwarded-Proto"), "https") {
			scheme = "https"
		}
		base = scheme + "://" + c.R.Host
	}
	body := "<?xml version='1.0' encoding='UTF-8'?>\n<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>\n" +
		"  <app appid='" + found.ID + "'>\n    <updatecheck codebase='" + html.EscapeString(base+"/api/v1/browser-extension/university-dlp.crx") +
		"' version='" + found.Version + "' />\n  </app>\n</gupdate>\n"
	return &core.Response{Raw: []byte(body), ContentType: "application/xml; charset=utf-8"}, nil
}

// extensionPackage is the signed package.
func extensionPackage(c *core.Ctx) (any, error) {
	if _, err := packed(); err != nil {
		return nil, err
	}
	data, err := os.ReadFile(filepath.Join(extensionFolder(), "university-dlp.crx"))
	if err != nil {
		return nil, core.Fail(404, "Пакет расширения не размещён на сервере")
	}
	return &core.Response{Raw: data, ContentType: "application/x-chrome-extension",
		Headers: map[string]string{"Content-Disposition": "attachment; filename=university-dlp.crx"}}, nil
}

// extensionStatus tells the console what the group policy should name.
func extensionStatus(c *core.Ctx) (any, error) {
	found, err := packed()
	if err != nil {
		return core.M{"packed": false}, nil
	}
	return core.M{"packed": true, "id": found.ID, "version": found.Version, "update_path": "/api/v1/browser-extension/update.xml"}, nil
}
