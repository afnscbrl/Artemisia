package guardrails

import (
	"context"
	"testing"
)

func TestScopePathPortAndDenyRules(t *testing.T) {
	p, _ := testPolicy(t, func(c *Config) {
		c.Scope = []string{"https://app.example.com/api", "!https://app.example.com/api/admin", "https://10.0.0.5:8443"}
	})
	allow := []string{
		"https://app.example.com/api",
		"https://app.example.com/api/",
		"https://app.example.com/api/users/1?x=1",
		"https://10.0.0.5:8443/x",
	}
	for _, u := range allow {
		if d := p.CheckURL(u); d.Action != ActionAllow {
			t.Fatalf("%s should be allowed: %+v", u, d)
		}
	}
	deny := []string{
		"https://app.example.com/api/admin",
		"https://app.example.com/apix",
		"https://app.example.com/other",
		"http://app.example.com/api",
		"https://app.example.com:8443/other",
		"https://10.0.0.5/x",
	}
	for _, u := range deny {
		if d := p.CheckURL(u); d.Action != ActionDeny {
			t.Fatalf("%s should be denied: %+v", u, d)
		}
	}
	// Path-scoped rules are deliberately not allowed to authorize raw CONNECT
	// traffic (the proxy cannot see the path).
	if p.AllowHost("app.example.com:443") {
		t.Fatal("path-scoped rule authorized CONNECT")
	}
	wild, _ := testPolicy(t, func(c *Config) { c.Scope = []string{"*.example.com"} })
	if !wild.AllowHost("a.example.com") {
		t.Fatal("wildcard subdomain not allowed")
	}
	if wild.AllowHost("example.com") {
		t.Fatal("wildcard must not match the apex domain")
	}
}

func TestDenyHostWinsOverAllowAll(t *testing.T) {
	p, _ := testPolicy(t, func(c *Config) {
		c.AllowAllEgress = true
		c.Scope = []string{"!evil.example"}
	})
	if d := p.CheckURL("https://evil.example/x"); d.Action != ActionDeny {
		t.Fatalf("deny host lost: %+v", d)
	}
	if d := p.CheckURL("https://ok.example/x"); d.Action != ActionAllow {
		t.Fatalf("allow-all broken: %+v", d)
	}
}

func TestPoCGuardModesAndScope(t *testing.T) {
	ctx := context.Background()
	body := "callback=http://10.1.2.3:8080/admin"
	p, _ := testPolicy(t, func(c *Config) { c.Scope = []string{"app.example.com"} })
	if d := p.CheckTargetPayload(ctx, "https://app.example.com/api", nil, body); d.Action != ActionDeny {
		t.Fatalf("private SSRF target should be denied: %+v", d)
	}

	p2, _ := testPolicy(t, func(c *Config) { c.Scope = []string{"app.example.com", "10.0.0.0/8"} })
	if d := p2.CheckTargetPayload(ctx, "https://app.example.com/api", nil, body); d.Action != ActionAllow {
		t.Fatalf("in-scope SSRF target should be allowed: %+v", d)
	}
	if d := p2.CheckTargetPayload(ctx, "https://app.example.com/api", nil, "callback=http://169.254.169.254/"); d.Action != ActionDeny {
		t.Fatalf("metadata must stay denied even in scope: %+v", d)
	}
	if d := p2.CheckTargetPayload(ctx, "https://app.example.com/api", nil, "callback=file:///etc/passwd"); d.Action != ActionDeny {
		t.Fatalf("dangerous scheme must stay denied: %+v", d)
	}

	p3, _ := testPolicy(t, func(c *Config) {
		c.PocGuard = "ask"
		c.Approve = func(context.Context, string, string) bool { return true }
	})
	if d := p3.CheckTargetPayload(ctx, "https://app.example.com/api", nil, body); d.Action != ActionAllow {
		t.Fatalf("ask mode with approval should allow: %+v", d)
	}
	p4, _ := testPolicy(t, func(c *Config) {
		c.PocGuard = "ask"
		c.Approve = func(context.Context, string, string) bool { return false }
	})
	if d := p4.CheckTargetPayload(ctx, "https://app.example.com/api", nil, body); d.Action != ActionDeny {
		t.Fatalf("ask mode with denial should deny: %+v", d)
	}
	p5, _ := testPolicy(t, func(c *Config) { c.PocGuard = "off" })
	if d := p5.CheckTargetPayload(ctx, "https://app.example.com/api", nil, body); d.Action != ActionAllow {
		t.Fatalf("off mode should allow: %+v", d)
	}
}

func TestPoCGuardAllowsRegisteredCallback(t *testing.T) {
	ctx := context.Background()
	p, _ := testPolicy(t, func(c *Config) { c.Scope = []string{"app.example.com"} })
	p.SetCallbackHosts([]string{"127.0.0.1:39331"})
	if d := p.CheckTargetPayload(ctx, "https://app.example.com/api", nil, "url=http://127.0.0.1:39331/proof"); d.Action != ActionAllow {
		t.Fatalf("registered OAST callback rejected: %+v", d)
	}
	if d := p.CheckTargetPayload(ctx, "https://app.example.com/api", nil, "url=http://127.0.0.1:9999/other"); d.Action != ActionDeny {
		t.Fatalf("unregistered loopback target allowed: %+v", d)
	}
}
