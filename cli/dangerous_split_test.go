package cli

import (
	"testing"

	tea "github.com/charmbracelet/bubbletea"
)

func TestGuardrailsDangerousSplitToggles(t *testing.T) {
	cases := []struct {
		key    string
		label  string
		is     func(*app) bool
		others []func(*app) bool
	}{
		{"allow-host", "host control",
			func(h *app) bool { return h.policy.HostControlAllowed() },
			[]func(*app) bool{
				func(h *app) bool { return h.policy.RawNetworkAllowed() },
				func(h *app) bool { return h.policy.InlineCodeAllowed() },
			}},
		{"allow-network", "raw network",
			func(h *app) bool { return h.policy.RawNetworkAllowed() },
			[]func(*app) bool{
				func(h *app) bool { return h.policy.HostControlAllowed() },
				func(h *app) bool { return h.policy.InlineCodeAllowed() },
			}},
		{"allow-exec", "inline code",
			func(h *app) bool { return h.policy.InlineCodeAllowed() },
			[]func(*app) bool{
				func(h *app) bool { return h.policy.HostControlAllowed() },
				func(h *app) bool { return h.policy.RawNetworkAllowed() },
			}},
	}
	for _, tc := range cases {
		t.Run(tc.key, func(t *testing.T) {
			m, h := newTestTUI(t)
			defer h.Close()
			m.setTab(tabGuardrails)
			m.guardCursor = guardKeyIndex(m, tc.key)
			if m.guardCursor < 0 {
				t.Fatalf("%s row missing from the Guardrails tab", tc.key)
			}
			m.Update(tea.KeyMsg{Type: tea.KeyEnter})
			if !tc.is(h) {
				t.Fatalf("%s toggle did not enable its category", tc.key)
			}
			for _, other := range tc.others {
				if other(h) {
					t.Fatalf("%s toggle also enabled an unrelated dangerous category", tc.key)
				}
			}
		})
	}
}
