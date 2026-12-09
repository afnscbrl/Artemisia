package guardrails

import (
	"context"
	"testing"
)

func TestDeviceSinkRedirectAllowed(t *testing.T) {
	p, _ := testPolicy(t, nil)
	for _, cmd := range []string{
		"echo hi >/dev/null",
		"ls 2>/dev/null",
		"cat file 1>/dev/null 2>&1",
		"make > /dev/full",
	} {
		if d := p.CheckCommand(context.Background(), cmd); d.Action != ActionAllow {
			t.Errorf("device-sink redirect denied: %q -> %+v", cmd, d)
		}
	}
	// Still blocked when redirecting outside the allowed roots.
	if d := p.CheckCommand(context.Background(), "echo hi > /etc/motd"); d.Action != ActionDeny {
		t.Fatalf("unexpected write outside roots allowed: %+v", d)
	}
}

func TestRawNetworkAndInlineCodeDenied(t *testing.T) {
	p, _ := testPolicy(t, func(c *Config) { c.Scope = []string{"target.test"} })
	deny := []string{
		"telnet db.internal 5432",
		"psql -h db.internal -U app",
		"redis-cli -h cache.internal",
		"openssl s_client -connect internal:443",
		"python3 -c 'import socket'",
		"node -e 'require(\"net\")'",
		"ruby -e 'TCPSocket.new(\"x\",1)'",
	}
	for _, cmd := range deny {
		if d := p.CheckCommand(context.Background(), cmd); d.Action != ActionDeny {
			t.Errorf("raw/inline command allowed: %q -> %+v", cmd, d)
		}
	}

	// A script file is not inline code and remains available.
	if d := p.CheckCommand(context.Background(), "python3 poc.py"); d.Action != ActionAllow {
		t.Fatalf("script file should be allowed: %+v", d)
	}

	// --allow-dangerous is the explicit escape hatch.
	pd, _ := testPolicy(t, func(c *Config) {
		c.AllowDangerous = true
		c.Approve = func(context.Context, string, string) bool { return true }
	})
	if d := pd.CheckCommand(context.Background(), "python3 -c 'print(1)'"); d.Action != ActionAllow {
		t.Fatalf("allow-dangerous did not permit inline code: %+v", d)
	}
}

func TestStrictEgressToggle(t *testing.T) {
	p, _ := testPolicy(t, func(c *Config) { c.StrictEgress = true })
	if !p.StrictEgressMode() {
		t.Fatal("strict egress not enabled from config")
	}
	p.SetStrictEgress(false)
	if p.StrictEgressMode() {
		t.Fatal("strict egress not disabled")
	}
	p.SetStrictEgress(true)
	if !p.StrictEgressMode() {
		t.Fatal("strict egress not re-enabled")
	}
}
