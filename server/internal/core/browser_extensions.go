package core

import (
	"encoding/json"
	"regexp"
	"slices"
)

// BrowserExtension describes the extension in one running browser family at the last heartbeat.
type BrowserExtension struct {
	Browser    string `json:"browser"`
	Status     string `json:"status"`
	Version    string `json:"version,omitempty"`
	LastSeenAt string `json:"last_seen_at,omitempty"`
}

var extensionVersion = regexp.MustCompile(`^[0-9]{1,5}(\.[0-9]{1,5}){0,3}$`)

// BrowserSnapshot replaces the whole snapshot with the heartbeat, even on downgrade.
// Missing or ambiguous evidence is unknown (null), never "no browsers running" ([]).
func BrowserSnapshot(os string, raw json.RawMessage) JSON {
	var sample []BrowserExtension
	if !IsWindowsOS(os) || len(raw) > 4096 || json.Unmarshal(raw, &sample) != nil || sample == nil {
		return nil
	}
	supported := []string{"chrome.exe", "msedge.exe", "brave.exe", "opera.exe", "vivaldi.exe", "browser.exe"}
	seen := make(map[string]bool)
	for i := range sample {
		ext := &sample[i]
		if seen[ext.Browser] || !slices.Contains(supported, ext.Browser) {
			return nil
		}
		seen[ext.Browser] = true
		switch ext.Status {
		case "active", "waiting", "missing", "unknown":
		default:
			return nil
		}
		if !extensionVersion.MatchString(ext.Version) {
			ext.Version = ""
		}
		if ext.LastSeenAt != "" {
			seenAt, err := ParseTime(ext.LastSeenAt)
			if err != nil {
				return nil
			}
			ext.LastSeenAt = Stamp(seenAt)
		}
	}
	return ToJSON(sample)
}

func BrowserExtensions(endpoint *Endpoint) []BrowserExtension {
	var sample []BrowserExtension
	if endpoint.BrowserState.Decode(&sample) != nil {
		return nil
	}
	return sample
}
