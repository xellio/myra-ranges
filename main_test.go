package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	myrasec "github.com/Myra-Security-GmbH/myrasec-go/v2"
	"github.com/Myra-Security-GmbH/myrasec-go/v2/pkg/types"
)

func TestParseCIDR(t *testing.T) {
	cases := map[string]string{
		"185.85.3.0/24":            "185.85.3.0/24",
		"185.85.3.7/24":            "185.85.3.0/24", // host bits masked
		"5.9.89.19":                "5.9.89.19/32",
		"5.9.89.19/32":             "5.9.89.19/32",
		" 2a01:4a0::/32 ":          "2a01:4a0::/32",
		"2a01:4f8:162:1346::2/128": "2a01:4f8:162:1346::2/128",
	}
	for in, want := range cases {
		p, err := parseCIDR(in)
		if err != nil {
			t.Fatalf("%q: %v", in, err)
		}
		if p.String() != want {
			t.Errorf("%q -> %s, want %s", in, p, want)
		}
	}
	for _, bad := range []string{"", "not-an-ip", "300.1.1.1/24", "10.0.0.0/33"} {
		if _, err := parseCIDR(bad); err == nil {
			t.Errorf("%q: expected error", bad)
		}
	}
}

func TestCanonicalRule(t *testing.T) {
	cases := map[string]string{
		"allow 1.2.3.4/32;":      "allow 1.2.3.4;",
		"allow 1.2.3.4;":         "allow 1.2.3.4;",
		"allow  10.0.0.7/8 ;":    "allow 10.0.0.0/8;",
		"allow 2a02:cb43::/32;":  "allow 2a02:cb43::/32;",
		"allow 2001:db8::1/128;": "allow 2001:db8::1;",
		"deny all;":              "deny all;",
		"deny\tall;":             "deny all;",
		"allow not-an-ip;":       "allow not-an-ip;",
		"satisfy any;":           "satisfy any;",
		"1.2.3.4/32":             "1.2.3.4",
		" 10.0.0.7/8 ":           "10.0.0.0/8",
		"2001:db8::1/128":        "2001:db8::1",
	}
	for in, want := range cases {
		if got := canonicalRule(in); got != want {
			t.Errorf("%q -> %q, want %q", in, got, want)
		}
	}
}

func TestRenderAndDiff(t *testing.T) {
	cfg := &configuration{Server: "nginx", ExtraAllow: []string{"127.0.0.1", "::1", "192.168.1.0/24"}}
	ranges := []string{"45.91.156.0/22", "5.9.89.19/32", "2a02:cb43::/32"}
	out := string(render(cfg, ranges))

	for _, want := range []string{
		"allow 127.0.0.1;", "allow ::1;", "allow 192.168.1.0/24;",
		"allow 45.91.156.0/22;", "allow 5.9.89.19;", "allow 2a02:cb43::/32;",
		"deny all;", "# 3 Myra ranges.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered snippet lacks %q:\n%s", want, out)
		}
	}
	if !strings.HasSuffix(strings.TrimSpace(out), "deny all;") {
		t.Errorf("deny all must be last")
	}

	// same content, different comments/order/spelling (/32 vs bare host) -> no diff
	old := "# hand-written\nallow 5.9.89.19/32;\nallow 192.168.1.0/24;\nallow ::1;\nallow 127.0.0.1;\nallow 2a02:cb43::/32;   # trailing comment\nallow 45.91.156.0/22;\ndeny all;\n"
	added, removed := diffAllows([]byte(old), []byte(out))
	if len(added) != 0 || len(removed) != 0 {
		t.Errorf("unexpected diff: +%v -%v", added, removed)
	}
	if string(normalize([]byte(old))) != string(normalize([]byte(out))) {
		t.Errorf("normalize should be equal")
	}

	// a range disappears and a new one appears
	newer := render(cfg, []string{"45.91.156.0/22", "80.90.0.0/20", "2a02:cb43::/32"})
	added, removed = diffAllows([]byte(out), newer)
	if len(added) != 1 || added[0] != "allow 80.90.0.0/20;" {
		t.Errorf("added = %v", added)
	}
	if len(removed) != 1 || removed[0] != "allow 5.9.89.19;" {
		t.Errorf("removed = %v", removed)
	}
}

func TestApplyRollsBackOnFailedTest(t *testing.T) {
	dir := t.TempDir()
	snippet := filepath.Join(dir, "myra-only.conf")
	current := []byte("allow 1.2.3.4;\ndeny all;\n")
	if err := os.WriteFile(snippet, current, 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := &configuration{Output: snippet, Test: "false", Reload: "true"}
	err := apply(cfg, current, []byte("allow 5.6.7.8;\ndeny all;\n"))
	if err == nil {
		t.Fatal("expected error from failing nginx test")
	}
	got, _ := os.ReadFile(snippet)
	if string(got) != string(current) {
		t.Errorf("snippet not restored after failed test: %q", got)
	}
	prev, _ := os.ReadFile(snippet + ".prev")
	if string(prev) != string(current) {
		t.Errorf(".prev not written: %q", prev)
	}
}

func TestApplySuccess(t *testing.T) {
	dir := t.TempDir()
	snippet := filepath.Join(dir, "myra-only.conf")
	cfg := &configuration{Output: snippet, Test: "true", Reload: "true"}
	rendered := []byte("allow 5.6.7.8;\ndeny all;\n")
	if err := apply(cfg, nil, rendered); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(snippet)
	if string(got) != string(rendered) {
		t.Errorf("snippet = %q", got)
	}
	if _, err := os.Stat(snippet + ".tmp"); err == nil {
		t.Errorf(".tmp left behind")
	}
}

func TestRenderHAProxy(t *testing.T) {
	cfg := &configuration{Server: "haproxy", ExtraAllow: []string{"127.0.0.1", "::1"}}
	out := string(render(cfg, []string{"45.91.156.0/22", "5.9.89.19/32", "2a02:cb43::/32"}))

	for _, want := range []string{"\n127.0.0.1\n", "\n::1\n", "\n45.91.156.0/22\n", "\n5.9.89.19\n", "\n2a02:cb43::/32\n"} {
		if !strings.Contains(out, want) {
			t.Errorf("rendered pattern file lacks %q:\n%s", want, out)
		}
	}
	for _, line := range strings.Split(out, "\n") {
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if _, err := parseCIDR(line); err != nil {
			t.Errorf("HAProxy pattern file must only contain CIDRs, got %q", line)
		}
	}

	old := "# hand-written\n5.9.89.19/32\n::1\n127.0.0.1\n2a02:cb43::/32\n45.91.156.0/22\n"
	added, removed := diffAllows([]byte(old), []byte(out))
	if len(added) != 0 || len(removed) != 0 {
		t.Errorf("unexpected diff: +%v -%v", added, removed)
	}
}

func TestLoadConfigDefaults(t *testing.T) {
	write := func(content string) string {
		path := filepath.Join(t.TempDir(), "config.yml")
		if err := os.WriteFile(path, []byte("token: x\n"+content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}

	cfg, err := loadConfig(write(""))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Server != "nginx" || cfg.Output != "/etc/nginx/snippets/myra-only.conf" || cfg.Test != "nginx -t" || cfg.Reload != "systemctl reload nginx" {
		t.Errorf("nginx defaults: %+v", cfg)
	}

	cfg, err = loadConfig(write("server: haproxy\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Output != "/etc/haproxy/myra-only.lst" || cfg.Test != "haproxy -c -f /etc/haproxy/haproxy.cfg" || cfg.Reload != "systemctl reload haproxy" {
		t.Errorf("haproxy defaults: %+v", cfg)
	}

	if _, err := loadConfig(write("server: apache\n")); err == nil {
		t.Errorf("expected error for unknown server")
	}
	if cfg.LogLevel != "info" {
		t.Errorf("default log_level = %q, want info", cfg.LogLevel)
	}
	if _, err := loadConfig(write("log_level: verbose\n")); err == nil {
		t.Errorf("expected error for unknown log_level")
	}
	// unknown keys (typos, pre-0.1.0 names like snippet) must not be ignored
	for _, key := range []string{"snippet: /tmp/x.conf\n", "ouptut: /tmp/x.conf\n"} {
		if _, err := loadConfig(write(key)); err == nil {
			t.Errorf("expected error for unknown key %q", key)
		}
	}
}

func TestRunCmdCapturesOutputBelowDebug(t *testing.T) {
	if err := runCmd("test", "echo hidden"); err != nil {
		t.Fatal(err)
	}
	err := runCmd("test", "ls /does-not-exist")
	if err == nil || !strings.Contains(err.Error(), "does-not-exist") {
		t.Errorf("failed command output missing from error: %v", err)
	}
}

func TestRangeUsable(t *testing.T) {
	now := time.Date(2026, 1, 10, 12, 0, 0, 0, time.UTC)
	at := func(d time.Duration) *types.DateTime { return &types.DateTime{Time: now.Add(d)} }
	lead := 24 * time.Hour

	cases := []struct {
		name string
		r    myrasec.IPRange
		lead time.Duration
		want bool
	}{
		{"no window", myrasec.IPRange{Enabled: true}, lead, true},
		{"disabled", myrasec.IPRange{Enabled: false}, lead, false},
		{"already valid", myrasec.IPRange{Enabled: true, ValidFrom: at(-time.Hour)}, lead, true},
		{"valid within lead", myrasec.IPRange{Enabled: true, ValidFrom: at(23 * time.Hour)}, lead, true},
		{"valid after lead", myrasec.IPRange{Enabled: true, ValidFrom: at(25 * time.Hour)}, lead, false},
		{"future, lead disabled", myrasec.IPRange{Enabled: true, ValidFrom: at(time.Hour)}, 0, false},
		{"expired", myrasec.IPRange{Enabled: true, ValidTo: at(-time.Hour)}, lead, false},
		{"not yet expired", myrasec.IPRange{Enabled: true, ValidTo: at(time.Hour)}, lead, true},
	}
	for _, c := range cases {
		if got := rangeUsable(c.r, now, c.lead); got != c.want {
			t.Errorf("%s: rangeUsable = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestLoadConfigAllowLead(t *testing.T) {
	load := func(extra string) (*configuration, error) {
		path := filepath.Join(t.TempDir(), "config.yml")
		if err := os.WriteFile(path, []byte("token: x\n"+extra), 0o600); err != nil {
			t.Fatal(err)
		}
		return loadConfig(path)
	}

	for content, want := range map[string]time.Duration{
		"":                  24 * time.Hour,
		"allow_lead: 0\n":   0,
		"allow_lead: 36h\n": 36 * time.Hour,
	} {
		cfg, err := load(content)
		if err != nil {
			t.Errorf("%q: %v", content, err)
			continue
		}
		if cfg.allowLead != want {
			t.Errorf("%q: allowLead = %v, want %v", content, cfg.allowLead, want)
		}
	}
	for _, bad := range []string{"allow_lead: -1h\n", "allow_lead: tomorrow\n"} {
		if _, err := load(bad); err == nil {
			t.Errorf("%q: expected an error", bad)
		}
	}
}
