package guardrails

import (
	"context"
	"testing"
)

type approveSpy struct {
	calls int
	last  string
	allow bool
}

func policyWithApproval(t *testing.T, mutate func(*Config), spy *approveSpy) *Policy {
	t.Helper()
	return mustPolicy(t, func(c *Config) {
		if mutate != nil {
			mutate(c)
		}
		c.Approve = func(_ context.Context, category, _ string) bool {
			spy.calls++
			spy.last = category
			return spy.allow
		}
	})
}

func mustPolicy(t *testing.T, mutate func(*Config)) *Policy {
	t.Helper()
	p, _ := testPolicy(t, mutate)
	return p
}

// OFF = explicit deny without asking; ON = ask, and the operator decides.
func TestDangerousAskWhenOnDenyWhenOff(t *testing.T) {
	ctx := context.Background()

	// OFF: denied, Approve is never called.
	spy := &approveSpy{allow: true}
	off := policyWithApproval(t, nil, spy)
	if d := off.CheckCommand(ctx, "sudo id"); d.Action != ActionDeny {
		t.Fatalf("off host should deny: %+v", d)
	}
	if spy.calls != 0 {
		t.Fatalf("approve called even with the category off: %d", spy.calls)
	}

	// ON + approve: allowed and the request carried the right category.
	spy = &approveSpy{allow: true}
	host := policyWithApproval(t, func(c *Config) { c.AllowHostControl = true }, spy)
	if d := host.CheckCommand(ctx, "sudo id"); d.Action != ActionAllow {
		t.Fatalf("on host + approval should allow: %+v", d)
	}
	if spy.calls != 1 || spy.last != "dangerous-host" {
		t.Fatalf("host approval calls=%d category=%q", spy.calls, spy.last)
	}

	// ON + operator denies: denied.
	spy = &approveSpy{allow: false}
	hostNo := policyWithApproval(t, func(c *Config) { c.AllowHostControl = true }, spy)
	if d := hostNo.CheckCommand(ctx, "sudo id"); d.Action != ActionDeny {
		t.Fatalf("on host + denial should deny: %+v", d)
	}

	// Network category.
	spy = &approveSpy{allow: true}
	net := policyWithApproval(t, func(c *Config) { c.AllowRawNetwork = true }, spy)
	if d := net.CheckCommand(ctx, "nmap 10.0.0.0/24"); d.Action != ActionAllow {
		t.Fatalf("on network + approval should allow: %+v", d)
	}
	if spy.last != "dangerous-network" {
		t.Fatalf("network category=%q", spy.last)
	}
	if d := net.CheckCommand(ctx, "sudo id"); d.Action != ActionDeny {
		t.Fatalf("network policy must not allow host: %+v", d)
	}

	// Exec category (inline code + destructive git).
	spy = &approveSpy{allow: true}
	exec := policyWithApproval(t, func(c *Config) { c.AllowInlineCode = true }, spy)
	for _, cmd := range []string{"python3 -c 'print(1)'", "git push origin main"} {
		if d := exec.CheckCommand(ctx, cmd); d.Action != ActionAllow {
			t.Fatalf("on exec + approval should allow %q: %+v", cmd, d)
		}
		if spy.last != "dangerous-exec" {
			t.Fatalf("exec category=%q", spy.last)
		}
	}
	if d := exec.CheckCommand(ctx, "sudo id"); d.Action != ActionDeny {
		t.Fatalf("exec policy must not allow host: %+v", d)
	}

	// Legacy master enables all three (still asking).
	spy = &approveSpy{allow: true}
	master := policyWithApproval(t, func(c *Config) { c.AllowDangerous = true }, spy)
	for _, cmd := range []string{"sudo id", "nmap 10.0.0.0/24", "python3 -c 'print(1)'", "git push origin main"} {
		if d := master.CheckCommand(ctx, cmd); d.Action != ActionAllow {
			t.Fatalf("legacy master should allow %q after approval: %+v", cmd, d)
		}
	}
}
