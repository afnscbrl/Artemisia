package guardrails

import (
	"context"
	"strings"
	"testing"
)

func TestAskReasonIncludesFullCommand(t *testing.T) {
	var got string
	p, _ := testPolicy(t, func(c *Config) {
		c.AllowInstall = true
		c.AllowHostControl = true
		c.AllowInlineCode = true
		c.Approve = func(_ context.Context, _, reason string) bool {
			got = reason
			return true
		}
	})
	ctx := context.Background()
	for _, cmd := range []string{
		`pip install requests==2.0`,
		`sudo id -u`,
		`python3 -c 'print(1)'`,
	} {
		got = ""
		if d := p.CheckCommand(ctx, cmd); d.Action != ActionAllow {
			t.Fatalf("%q was not approved: %+v", cmd, d)
		}
		if !strings.Contains(got, cmd) {
			t.Fatalf("ask reason does not contain the exact command %q: %q", cmd, got)
		}
	}
}
