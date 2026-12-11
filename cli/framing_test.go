package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afnscbrl/Norma/llm"
)

func TestUntrustedFramingModes(t *testing.T) {
	if got := untrustedToolsFor("off"); got != nil {
		t.Fatalf("off = %v", got)
	}
	network := untrustedToolsFor("network")
	joined := strings.Join(network, ",")
	for _, want := range []string{"HttpRequest", "Bash", "WebSocket", "GRPC", "mcp__*"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("network framing missing %s: %v", want, network)
		}
	}
	if all := untrustedToolsFor("all"); len(all) != 1 || all[0] != "*" {
		t.Fatalf("all = %v", all)
	}
}

func TestUntrustedFramingNetworkFramesBash(t *testing.T) {
	for _, mode := range []string{"off", "network"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			cfg := defaultConfig()
			cfg.Model = "fake"
			cfg.SessionsDir = dir
			cfg.WorkingDir = dir
			cfg.SkillsDir = ""
			cfg.RSIMode = "off"
			cfg.OAST = "off"
			cfg.Sandbox = "off"
			cfg.Permission = "bypass"
			cfg.UntrustedFraming = mode

			prov := &fakeProvider{turns: [][]llm.StreamEvent{
				{
					{Type: llm.SEToolUseStart, ToolID: "call-1", ToolName: "Bash"},
					{Type: llm.SEToolInputJSON, Text: `{"command":"echo target-controlled"}`},
					{Type: llm.SEMessageDelta, StopReason: "tool_use"},
					{Type: llm.SEMessageStop},
				},
				{
					{Type: llm.SETextDelta, Text: "done"},
					{Type: llm.SEMessageDelta, StopReason: "end_turn"},
					{Type: llm.SEMessageStop},
				},
			}}
			h, err := newHarnessWithProvider(cfg, "framing-"+mode, false, callbacks{}, prov)
			if err != nil {
				t.Fatal(err)
			}
			defer h.Close()
			for _, err := range h.sess.Prompt(context.Background(), "run it") {
				if err != nil {
					t.Fatal(err)
				}
			}
			raw, err := os.ReadFile(filepath.Join(dir, "framing-"+mode+".jsonl"))
			if err != nil {
				t.Fatal(err)
			}
			framed := strings.Contains(string(raw), "UNTRUSTED_OUTPUT")
			if mode == "network" && !framed {
				t.Fatalf("network mode did not frame Bash output")
			}
			if mode == "off" && framed {
				t.Fatalf("off mode framed Bash output")
			}
		})
	}
}
