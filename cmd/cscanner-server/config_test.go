package main

import (
	"bufio"
	"flag"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"cscanner/internal/accounts"
)

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "server.toml")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("writing config: %v", err)
	}
	return path
}

func TestParseServerConfigReadsEverySupportedShape(t *testing.T) {
	path := writeConfig(t, `
# CScanner server configuration
listen = "127.0.0.1:8443"
data_dir = "/var/lib/cscanner"   # trailing comment
database_url = 'postgres://cscanner@localhost:5432/cscanner?sslmode=require'
tls_cert = "/etc/cscanner/tls/server.crt"
log_level = "info"
notify_silent_after = "24h"
vuln_sync_interval = "6h"
vuln_no_startup_refresh = true
ready_min_free = 268435456
allow_unauthenticated_nonloopback = false
trusted_proxies = "10.0.0.0/8,192.168.0.0/16"
`)
	values, err := parseServerConfig(path)
	if err != nil {
		t.Fatalf("parseServerConfig: %v", err)
	}
	want := map[string]string{
		"addr":                              "127.0.0.1:8443",
		"data-dir":                          "/var/lib/cscanner",
		"database-url":                      "postgres://cscanner@localhost:5432/cscanner?sslmode=require",
		"tls-cert":                          "/etc/cscanner/tls/server.crt",
		"log-level":                         "info",
		"notify-silent-after":               "24h",
		"vuln-sync-interval":                "6h",
		"vuln-no-startup-refresh":           "true",
		"ready-min-free":                    "268435456",
		"allow-unauthenticated-nonloopback": "false",
		"trusted-proxies":                   "10.0.0.0/8,192.168.0.0/16",
	}
	for name, value := range want {
		if got := values[name]; got != value {
			t.Errorf("%s = %q, want %q", name, got, value)
		}
	}
}

func TestParseServerConfigRefusesBadInput(t *testing.T) {
	cases := []struct {
		name string
		body string
		want string
	}{
		{"unknown key", "listne = \"127.0.0.1:8443\"\n", "unknown configuration key"},
		{"duplicate key", "listen = \"a\"\nlisten = \"b\"\n", "already set"},
		{"no equals", "listen \"a\"\n", "expected key = value"},
		{"section", "[server]\nlisten = \"a\"\n", "sections are not supported"},
		{"unquoted string", "listen = 127.0.0.1:8443\n", "not a quoted string"},
		{"bad duration", "notify_silent_after = \"soon\"\n", "not a duration"},
		{"bad bool", "vuln_no_startup_refresh = yes\n", "not true or false"},
		{"bad number", "ready_min_free = lots\n", "not a non-negative integer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, err := parseServerConfig(writeConfig(t, tc.body))
			if err == nil {
				t.Fatalf("parseServerConfig accepted %q", tc.body)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %v, want it to contain %q", err, tc.want)
			}
		})
	}
}

func TestSplitCSVTrimsAndDropsEmptyEntries(t *testing.T) {
	got := splitCSV(" 10.0.0.0/8, ,192.168.10.5,, ")
	if len(got) != 2 || got[0] != "10.0.0.0/8" || got[1] != "192.168.10.5" {
		t.Errorf("splitCSV = %#v, want [10.0.0.0/8 192.168.10.5]", got)
	}
	if got := splitCSV(" "); len(got) != 0 {
		t.Errorf("splitCSV(blank) = %#v, want empty", got)
	}
}

func TestApplyServerConfigKeepsExplicitFlagsAndEnvironment(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	addr := fs.String("addr", "127.0.0.1:8443", "")
	dataDir := fs.String("data-dir", "cscanner-data", "")
	dbURL := fs.String("database-url", os.Getenv("CSCANNER_DATABASE_URL"), "")
	minFree := fs.Uint64("ready-min-free", 256<<20, "")
	if err := fs.Parse([]string{"-data-dir", "/flag/data"}); err != nil {
		t.Fatalf("parse flags: %v", err)
	}
	visited := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { visited[f.Name] = true })
	values := map[string]string{
		"addr":           "0.0.0.0:9443",
		"data-dir":       "/file/data",
		"database-url":   "postgres://file/db",
		"ready-min-free": "1024",
	}
	t.Setenv("CSCANNER_DATABASE_URL", "")
	if err := applyServerConfig(fs.Set, func(name string) bool { return visited[name] }, values); err != nil {
		t.Fatalf("applyServerConfig: %v", err)
	}
	if *addr != "0.0.0.0:9443" {
		t.Errorf("addr = %q, want the file value", *addr)
	}
	if *dataDir != "/flag/data" {
		t.Errorf("data-dir = %q, want the explicit flag to win", *dataDir)
	}
	if *minFree != 1024 {
		t.Errorf("ready-min-free = %d, want 1024", *minFree)
	}
	if *dbURL != "postgres://file/db" {
		t.Errorf("database-url = %q, want the file value without the environment", *dbURL)
	}

	// The environment sits between the file and flags.
	t.Setenv("CSCANNER_DATABASE_URL", "postgres://env/db")
	fs2 := flag.NewFlagSet("test2", flag.ContinueOnError)
	db2 := fs2.String("database-url", os.Getenv("CSCANNER_DATABASE_URL"), "")
	addr2 := fs2.String("addr", "", "")
	visited2 := map[string]bool{}
	if err := applyServerConfig(fs2.Set, func(name string) bool { return visited2[name] }, map[string]string{
		"database-url": "postgres://file/db",
		"addr":         "127.0.0.1:8443",
	}); err != nil {
		t.Fatalf("applyServerConfig with env: %v", err)
	}
	if *db2 != "postgres://env/db" {
		t.Errorf("database-url = %q, want the environment to win over the file", *db2)
	}
	if *addr2 != "127.0.0.1:8443" {
		t.Errorf("addr = %q, want the file value", *addr2)
	}
}

func TestBootstrapAdminCreatesFirstAdministratorOnce(t *testing.T) {
	dir := t.TempDir()
	users := filepath.Join(dir, "users.json")

	oldStderr := os.Stderr
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatalf("pipe: %v", err)
	}
	os.Stderr = w
	bootErr := bootstrapAdminAccount(users, "admin@example.internal")
	w.Close()
	os.Stderr = oldStderr
	output, _ := io.ReadAll(r)
	r.Close()
	if bootErr != nil {
		t.Fatalf("bootstrapAdminAccount: %v", bootErr)
	}

	password := ""
	scanner := bufio.NewScanner(strings.NewReader(string(output)))
	for scanner.Scan() {
		if rest, ok := strings.CutPrefix(scanner.Text(), "one-time password: "); ok {
			password = rest
		}
	}
	if password == "" {
		t.Fatalf("bootstrap output did not include a one-time password:\n%s", output)
	}
	set, err := accounts.LoadFile(users)
	if err != nil {
		t.Fatalf("LoadFile after bootstrap: %v", err)
	}
	acct, ok := set.Lookup("admin@example.internal")
	if !ok || acct.Role != accounts.RoleAdmin {
		t.Fatalf("bootstrap account = %+v, ok %v", acct, ok)
	}
	if _, ok := set.Verify("admin@example.internal", password); !ok {
		t.Error("the printed one-time password does not verify against the stored hash")
	}

	// A second bootstrap must not overwrite existing accounts.
	if err := bootstrapAdminAccount(users, "another@example.internal"); err == nil {
		t.Error("bootstrapAdminAccount accepted a file that already holds accounts")
	}
	if err := bootstrapAdminAccount(users, ""); err == nil {
		t.Error("bootstrapAdminAccount accepted an empty account name")
	}
}
