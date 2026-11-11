// Package collector turns lines of existing mail, proxy and print logs into events for the server.
// It only observes logs: an event never claims that traffic was intercepted or blocked.
package collector

import (
	"crypto/sha1"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Formats are the log formats ParseLine understands.
var Formats = []string{"jsonl", "squid", "postfix-json"}

// Event is one observation as the server accepts it.
type Event struct {
	EventID    string         `json:"event_id"`
	EventType  string         `json:"event_type"`
	OccurredAt string         `json:"occurred_at"`
	Username   string         `json:"username"`
	Details    map[string]any `json:"details"`
}

// The namespace for names that are URLs (RFC 4122, appendix C).
var namespaceURL = [16]byte{0x6b, 0xa7, 0xb8, 0x11, 0x9d, 0xad, 0x11, 0xd1, 0x80, 0xb4, 0x00, 0xc0, 0x4f, 0xd4, 0x30, 0xc8}

// EventID derives the identifier of an event from the place of its line in the log (a name-based UUID,
// version 5). The same line always gets the same identifier, so a line delivered twice - also by the
// collector of release 0.5.0 - is recognised by the server as a duplicate.
func EventID(source string) string {
	hash := sha1.New()
	hash.Write(namespaceURL[:])
	hash.Write([]byte(source))
	sum := hash.Sum(nil)[:16]
	sum[6] = sum[6]&0x0f | 0x50
	sum[8] = sum[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// A delivery line of Postfix: queue identifier, domain of the recipient (never the mailbox) and the result.
var delivery = regexp.MustCompile(`postfix/[^\[]+\[\p{Nd}+\]:[\t\n\v\f\r\x1c-\x1f\x{85}\p{Z}]+([A-Za-z0-9]+):.*?to=<[^@<>]+@([^<>]+)>.*?status=(sent|deferred|bounced)`)

// ParseLine reads one log line. It returns nil without an error for a line that describes no event
// (a Postfix line that is not a delivery). sourceID names the place of the line and fixes its identifier.
func ParseLine(format, line, sourceID string) (*Event, error) {
	switch format {
	case "jsonl":
		value, err := object(line)
		if err != nil {
			return nil, err
		}
		event := &Event{EventID: EventID(sourceID), Details: map[string]any{}}
		var ok bool
		if event.EventType, ok = value["event_type"].(string); !ok {
			return nil, errors.New("event_type: a text value is required")
		}
		if event.OccurredAt, ok = value["occurred_at"].(string); !ok {
			return nil, errors.New("occurred_at: a text value is required")
		}
		if username, present := value["username"]; present {
			if event.Username, ok = username.(string); !ok {
				return nil, errors.New("username: a text value is required")
			}
		}
		if details, present := value["details"]; present {
			if event.Details, ok = details.(map[string]any); !ok {
				return nil, errors.New("details: an object is required")
			}
		}
		// Whatever the log says, a log adapter has only observed.
		event.Details["enforcement_status"] = "audit"
		return event, nil

	case "squid":
		fields := strings.Fields(line)
		if len(fields) < 10 {
			return nil, errors.New("Expected native Squid access.log format")
		}
		timestamp, elapsed, client, result, size, method, address, identity := fields[0], fields[1], fields[2], fields[3], fields[4], fields[5], fields[6], fields[7]
		// Only the host is kept: the path and the query of a request may carry personal data and secrets.
		domain, err := hostname(address)
		if err != nil {
			return nil, err
		}
		moment, err := unixMoment(timestamp)
		if err != nil {
			return nil, err
		}
		responseBytes, err := integer(size)
		if err != nil {
			return nil, err
		}
		elapsedMS, err := integer(elapsed)
		if err != nil {
			return nil, err
		}
		username := ""
		if identity != "-" {
			username = truncate(identity, 200)
		}
		return &Event{EventID: EventID(sourceID), EventType: "web.request_observed", OccurredAt: isoUTC(moment), Username: username, Details: map[string]any{
			"domain": domain, "method": method, "client_ip": client, "proxy_result": result, "response_bytes": responseBytes, "elapsed_ms": elapsedMS,
			"enforcement_status": "audit", "inspection_status": "not_inspected",
		}}, nil

	case "postfix-json":
		value, err := object(line)
		if err != nil {
			return nil, err
		}
		message, ok := value["message"].(string)
		if !ok {
			return nil, errors.New("message: a text value is required")
		}
		match := delivery.FindStringSubmatch(message)
		if match == nil {
			return nil, nil
		}
		stamp, ok := value["timestamp"].(string)
		if !ok {
			return nil, errors.New("timestamp: a text value is required")
		}
		moment, zoned, err := parseISO(strings.ReplaceAll(stamp, "Z", "+00:00"))
		if err != nil {
			return nil, err
		}
		if !zoned {
			return nil, errors.New("Timestamp must include timezone")
		}
		return &Event{EventID: EventID(sourceID), EventType: "email.delivery_observed", OccurredAt: isoUTC(moment), Details: map[string]any{
			"domain": strings.ToLower(match[2]), "queue_id": match[1], "delivery_status": match[3],
			"enforcement_status": "audit", "inspection_status": "not_inspected",
		}}, nil
	}
	return nil, errors.New("Unknown format")
}

// object decodes a line that must be exactly one JSON object. Numbers keep their written form.
func object(line string) (map[string]any, error) {
	decoder := json.NewDecoder(strings.NewReader(line))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, fmt.Errorf("the line is not JSON: %w", err)
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("the line is not JSON: extra data after the value")
	}
	record, ok := value.(map[string]any)
	if !ok {
		return nil, errors.New("the line is not a JSON object")
	}
	return record, nil
}

func truncate(text string, n int) string {
	if runes := []rune(text); len(runes) > n {
		return string(runes[:n])
	}
	return text
}

var (
	decimalShape = regexp.MustCompile(`^[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?$`)
	futureHost   = regexp.MustCompile(`^v[a-fA-F0-9]+\..+$`)
)

// integer reads a whole number of any size.
func integer(text string) (json.Number, error) {
	number, ok := new(big.Int).SetString(text, 10)
	if !ok {
		return "", fmt.Errorf("invalid whole number: %q", text)
	}
	return json.Number(number.String()), nil
}

// unixMoment reads seconds since 1970 with a fraction, rounded to microseconds (half to even).
func unixMoment(text string) (time.Time, error) {
	if !decimalShape.MatchString(text) {
		return time.Time{}, fmt.Errorf("could not convert string to float: %q", text)
	}
	value, err := strconv.ParseFloat(text, 64)
	if err != nil || math.IsInf(value, 0) {
		return time.Time{}, fmt.Errorf("timestamp out of range: %q", text)
	}
	whole, fraction := math.Modf(value)
	micro := math.RoundToEven(fraction * 1e6)
	if micro >= 1e6 {
		micro -= 1e6
		whole++
	} else if micro < 0 {
		micro += 1e6
		whole--
	}
	if math.Abs(whole) > 1e12 {
		return time.Time{}, fmt.Errorf("timestamp out of range: %q", text)
	}
	moment := time.Unix(int64(whole), int64(micro)*1000).UTC()
	if moment.Year() < 1 || moment.Year() > 9999 {
		return time.Time{}, fmt.Errorf("timestamp out of range: %q", text)
	}
	return moment, nil
}

// isoUTC formats a moment in UTC; the fraction is written only when there is one.
func isoUTC(moment time.Time) string {
	moment = moment.UTC()
	if moment.Nanosecond()/1000 == 0 {
		return moment.Format("2006-01-02T15:04:05+00:00")
	}
	return moment.Format("2006-01-02T15:04:05.000000+00:00")
}

const schemeCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+-."

// hostname returns the host of a request address in lower case: "https://Host:443/path?query" and
// "host:443" (CONNECT) both give "host". Empty when the address names no host.
func hostname(address string) (string, error) {
	if !strings.Contains(address, "://") {
		address = "//" + address
	}
	address = strings.TrimLeftFunc(address, func(r rune) bool { return r <= ' ' })
	address = strings.NewReplacer("\t", "", "\r", "", "\n", "").Replace(address)
	if i := strings.IndexByte(address, ':'); i > 0 && (address[0]|0x20 >= 'a' && address[0]|0x20 <= 'z') && strings.Trim(address[:i], schemeCharacters) == "" {
		address = address[i+1:]
	}
	if !strings.HasPrefix(address, "//") {
		return "", nil
	}
	location := address[2:]
	if end := strings.IndexAny(location, "/?#"); end >= 0 {
		location = location[:end]
	}
	invalid := errors.New("Invalid IPv6 URL")
	opened, closed := strings.Contains(location, "["), strings.Contains(location, "]")
	if opened != closed {
		return "", invalid
	}
	host := location[strings.LastIndexByte(location, '@')+1:]
	if before, bracketed, found := strings.Cut(host, "["); found {
		var after string
		host, after, _ = strings.Cut(bracketed, "]")
		if before != "" || (after != "" && !strings.HasPrefix(after, ":")) {
			return "", invalid
		}
	} else {
		host, _, _ = strings.Cut(host, ":")
	}
	if opened {
		// What stands in brackets must be an IPv6 address (or the reserved "vN." form).
		if strings.HasPrefix(host, "v") {
			if !futureHost.MatchString(host) {
				return "", invalid
			}
		} else if ip, err := netip.ParseAddr(host); err != nil || ip.Is4() {
			return "", invalid
		}
	}
	// The zone of a scoped IPv6 address keeps its case.
	name, zone, scoped := strings.Cut(host, "%")
	name = strings.ToLower(name)
	if scoped {
		name += "%" + zone
	}
	return name, nil
}
