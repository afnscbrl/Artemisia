package oast

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestCallbackEvents(t *testing.T) {
	srv, err := New(Config{ListenAddr: "127.0.0.1:0", SessionDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	u, err := srv.URL("avatar-import")
	if err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodPost, u+"?probe=1", strings.NewReader("hello-oast"))
	req.Header.Set("X-Proof", "yes")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	events := srv.Events("", 2*time.Second)
	if len(events) != 1 {
		t.Fatalf("events = %d", len(events))
	}
	ev := events[0]
	if ev.Label != "avatar-import" || ev.Method != http.MethodPost || ev.Body != "hello-oast" {
		t.Fatalf("unexpected event: %+v", ev)
	}
	if got := ev.Headers["X-Proof"]; len(got) != 1 || got[0] != "yes" {
		t.Fatalf("headers = %+v", ev.Headers)
	}
	first := ev.ReceivedAt
	if again := srv.Events(first, 0); len(again) != 0 {
		t.Fatalf("since filter returned %d events", len(again))
	}
	srv.Clear()
	if got := srv.Events("", 0); len(got) != 0 {
		t.Fatalf("clear left %d events", len(got))
	}
}
