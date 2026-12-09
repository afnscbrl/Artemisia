package guardrails

import "testing"

func TestPolicyLiveMutators(t *testing.T) {
	p, _ := testPolicy(t, nil)

	if p.OfflineMode() {
		t.Fatal("offline should default to false")
	}
	if p.AllowHost("app.example.com") {
		t.Fatal("host outside scope should be denied")
	}

	p.SetEgress([]string{"app.example.com", "10.0.0.0/8"}, nil)
	if !p.AllowHost("app.example.com") {
		t.Fatal("scoped host should be allowed after SetEgress")
	}
	if !p.AllowHost("staging.app.example.com") {
		t.Fatal("subdomain should inherit the scope rule")
	}
	if !p.AllowHost("10.1.2.3") {
		t.Fatal("CIDR should allow an address in range")
	}

	p.SetOffline(true)
	if !p.OfflineMode() {
		t.Fatal("offline toggle did not stick")
	}
	if p.AllowHost("app.example.com") {
		t.Fatal("offline mode must deny egress")
	}
	if d := p.CheckURL("https://app.example.com/"); d.Action != ActionDeny {
		t.Fatalf("offline CheckURL = %q, want deny", d.Action)
	}
	p.SetOffline(false)

	p.SetAllowAllEgress(true)
	if !p.AllowHost("anywhere.example.net") {
		t.Fatal("allow-all-egress should permit any host")
	}
	p.SetAllowAllEgress(false)

	p.SetAllowSecrets(true)
	p.SetAllowInstall(true)
	p.SetAllowDangerous(true)
	if !p.SecretsAllowed() || !p.InstallAllowed() || !p.DangerousAllowed() {
		t.Fatal("allow flags did not stick")
	}

	p.SetEgress(nil, nil)
	if p.AllowHost("app.example.com") {
		t.Fatal("cleared scope should deny non-loopback hosts")
	}
	if !p.AllowHost("127.0.0.1:8080") {
		t.Fatal("loopback must always be allowed")
	}
}

func TestProxySetUpstream(t *testing.T) {
	p, _ := testPolicy(t, nil)
	pr, err := StartProxy(p, NewNoise("off"), "")
	if err != nil {
		t.Fatal(err)
	}
	defer pr.Close()

	if pr.Upstream() != "" {
		t.Fatalf("upstream = %q, want empty", pr.Upstream())
	}
	if err := pr.SetUpstream("http://127.0.0.1:8080"); err != nil {
		t.Fatal(err)
	}
	if got := pr.Upstream(); got != "http://127.0.0.1:8080" {
		t.Fatalf("upstream = %q", got)
	}
	if err := pr.SetUpstream("not a url"); err == nil {
		t.Fatal("invalid upstream should be rejected")
	}
	if err := pr.SetUpstream(""); err != nil {
		t.Fatal(err)
	}
	if pr.Upstream() != "" {
		t.Fatal("clearing upstream failed")
	}
}
