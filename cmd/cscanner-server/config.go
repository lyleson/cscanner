package main

// Server configuration file support (DEPLOYMENT.md §2).
//
// The file is the flat TOML subset the deployment guide shows: one
// `key = "value"` (or number or boolean) per line, with `#` comments. There are
// no sections, arrays or tables; a line this parser does not understand is an
// error, not something skipped, because a setting that was silently ignored is
// how a server ends up listening on the wrong address or using the wrong
// database. Unknown keys are refused for the same reason.
//
// Precedence is file, then CSCANNER_* environment, then explicit flags.

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"
)

// configKeys maps a configuration file key to the server flag it sets and the
// value shape that flag accepts.
type configKind int

const (
	configString configKind = iota
	configDuration
	configUint
	configBool
)

type configKey struct {
	flag string
	kind configKind
}

var serverConfigKeys = map[string]configKey{
	"listen":                            {"addr", configString},
	"data_dir":                          {"data-dir", configString},
	"database_url":                      {"database-url", configString},
	"catalogue":                         {"catalogue", configString},
	"policy":                            {"policy", configString},
	"policy_group":                      {"policy-group", configString},
	"enroll_token_file":                 {"enroll-token-file", configString},
	"users_file":                        {"users-file", configString},
	"tls_cert":                          {"tls-cert", configString},
	"tls_key":                           {"tls-key", configString},
	"log_level":                         {"log-level", configString},
	"notify_url":                        {"notify-url", configString},
	"notify_silent_after":               {"notify-silent-after", configDuration},
	"vuln_feeds":                        {"vuln-feeds", configString},
	"vuln_sync_interval":                {"vuln-sync-interval", configDuration},
	"vuln_max_age":                      {"vuln-max-age", configDuration},
	"vuln_no_startup_refresh":           {"vuln-no-startup-refresh", configBool},
	"ready_min_free":                    {"ready-min-free", configUint},
	"allow_unauthenticated_nonloopback": {"allow-unauthenticated-nonloopback", configBool},
	"trusted_proxies":                   {"trusted-proxies", configString},
}

// parseServerConfig reads the configuration file at path and returns flag names
// with their normalized values, ready for flag.FlagSet.Set. Every key must be
// known, every value must parse, and no key may appear twice.
func parseServerConfig(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading configuration %s: %w", path, err)
	}
	out := map[string]string{}
	seen := map[string]int{}
	for i, line := range strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n") {
		lineNo := i + 1
		text := strings.TrimSpace(stripTOMLComment(line))
		if text == "" {
			continue
		}
		if strings.HasPrefix(text, "[") {
			return nil, fmt.Errorf("%s:%d: sections are not supported; use flat key = value lines", path, lineNo)
		}
		key, rawValue, ok := strings.Cut(text, "=")
		if !ok {
			return nil, fmt.Errorf("%s:%d: expected key = value", path, lineNo)
		}
		key = strings.TrimSpace(key)
		rawValue = strings.TrimSpace(rawValue)
		if key == "" || !validConfigKeyName(key) {
			return nil, fmt.Errorf("%s:%d: %q is not a valid configuration key", path, lineNo, key)
		}
		spec, known := serverConfigKeys[key]
		if !known {
			return nil, fmt.Errorf("%s:%d: unknown configuration key %q (supported keys: %s)", path, lineNo, key, strings.Join(sortedConfigKeys(), ", "))
		}
		if prev, dup := seen[key]; dup {
			return nil, fmt.Errorf("%s:%d: %s is already set on line %d", path, lineNo, key, prev)
		}
		seen[key] = lineNo
		value, err := parseConfigValue(spec.kind, rawValue)
		if err != nil {
			return nil, fmt.Errorf("%s:%d: %s: %w", path, lineNo, key, err)
		}
		out[spec.flag] = value
	}
	return out, nil
}

// applyServerConfig sets flags from the file only when the operator did not
// pass them explicitly. CSCANNER_DATABASE_URL has its own environment override,
// so it wins over the file just as it wins over the flag default.
func applyServerConfig(set func(name, value string) error, visited func(name string) bool, values map[string]string) error {
	for name, value := range values {
		if visited(name) {
			continue
		}
		if name == "database-url" && os.Getenv("CSCANNER_DATABASE_URL") != "" {
			continue
		}
		if err := set(name, value); err != nil {
			return fmt.Errorf("configuration: %s: %w", name, err)
		}
	}
	return nil
}

func validConfigKeyName(key string) bool {
	for _, c := range key {
		if c < 'a' || c > 'z' {
			if c < '0' || c > '9' {
				if c != '_' {
					return false
				}
			}
		}
	}
	return true
}

func sortedConfigKeys() []string {
	keys := make([]string, 0, len(serverConfigKeys))
	for k := range serverConfigKeys {
		keys = append(keys, k)
	}
	for i := 1; i < len(keys); i++ {
		for j := i; j > 0 && keys[j] < keys[j-1]; j-- {
			keys[j], keys[j-1] = keys[j-1], keys[j]
		}
	}
	return keys
}

// stripTOMLComment removes a # comment that is outside a quoted string.
func stripTOMLComment(line string) string {
	inQuote := byte(0)
	escaped := false
	for i := 0; i < len(line); i++ {
		c := line[i]
		if inQuote != 0 {
			switch {
			case escaped:
				escaped = false
			case c == '\\' && inQuote == '"':
				escaped = true
			case c == inQuote:
				inQuote = 0
			}
			continue
		}
		switch c {
		case '"', '\'':
			inQuote = c
		case '#':
			return line[:i]
		}
	}
	return line
}

func parseConfigValue(kind configKind, raw string) (string, error) {
	if raw == "" {
		return "", fmt.Errorf("missing value")
	}
	switch kind {
	case configString, configDuration:
		s, err := parseTOMLString(raw)
		if err != nil {
			return "", err
		}
		if kind == configDuration {
			if _, err := time.ParseDuration(s); err != nil {
				return "", fmt.Errorf("%q is not a duration (examples: 6h, 30m, 24h)", s)
			}
		}
		return s, nil
	case configUint:
		if _, err := strconv.ParseUint(raw, 10, 64); err != nil {
			return "", fmt.Errorf("%q is not a non-negative integer", raw)
		}
		return raw, nil
	case configBool:
		if raw != "true" && raw != "false" {
			return "", fmt.Errorf("%q is not true or false", raw)
		}
		return raw, nil
	default:
		return "", fmt.Errorf("unsupported value type")
	}
}

// parseTOMLString accepts a basic "..." string with escapes or a literal '...'
// string, and requires the value to be a single string.
func parseTOMLString(raw string) (string, error) {
	if len(raw) < 2 {
		return "", fmt.Errorf("%q is not a quoted string", raw)
	}
	switch raw[0] {
	case '"':
		if raw[len(raw)-1] != '"' {
			return "", fmt.Errorf("unterminated string %s", raw)
		}
		s, err := strconv.Unquote(raw)
		if err != nil {
			return "", fmt.Errorf("invalid quoted string %s: %w", raw, err)
		}
		return s, nil
	case '\'':
		if raw[len(raw)-1] != '\'' {
			return "", fmt.Errorf("unterminated string %s", raw)
		}
		return raw[1 : len(raw)-1], nil
	default:
		return "", fmt.Errorf("%q is not a quoted string", raw)
	}
}
