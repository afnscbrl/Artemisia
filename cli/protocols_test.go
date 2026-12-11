package cli

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coder/websocket"
)

func TestWebSocketToolEcho(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer c.Close(websocket.StatusNormalClosure, "")
		typ, data, err := c.Read(r.Context())
		if err != nil {
			return
		}
		_ = c.Write(r.Context(), typ, append([]byte("echo:"), data...))
	}))
	defer srv.Close()

	dir := t.TempDir()
	tl := newWebSocketTool(filepath.Join(dir, "ws"), nil, nil, "")
	raw := fmtJSON(t, map[string]any{
		"url":        "ws" + strings.TrimPrefix(srv.URL, "http"),
		"messages":   []string{"hello"},
		"read_count": 1,
	})
	res, err := tl.Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("websocket tool error: %s", res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "echo:hello") {
		t.Fatalf("missing echo: %s", out)
	}
	var parsed struct {
		Saved    string   `json:"saved"`
		Received []string `json:"received"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("non-json output: %v\n%s", err, out)
	}
	if parsed.Saved == "" || len(parsed.Received) != 1 {
		t.Fatalf("missing evidence: %+v", parsed)
	}
	if _, err := os.Stat(parsed.Saved); err != nil {
		t.Fatalf("saved transcript: %v", err)
	}
}

func TestGRPCToolUsesGrpcurl(t *testing.T) {
	bin := t.TempDir()
	script := filepath.Join(bin, "grpcurl")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"fake-grpcurl $@\"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	tl := newGRPCTool(t.TempDir(), nil, nil, "")
	raw := fmtJSON(t, map[string]any{
		"address":   "127.0.0.1:50051",
		"action":    "list",
		"plaintext": true,
	})
	res, err := tl.Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("grpc tool error: %s", res.Flatten())
	}
	out := res.Flatten()
	if !strings.Contains(out, "fake-grpcurl") || !strings.Contains(out, "-plaintext") || !strings.Contains(out, "list") {
		t.Fatalf("grpcurl not invoked as expected: %s", out)
	}
}

func fmtJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
