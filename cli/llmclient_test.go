package cli

import (
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestHeaderRoundTripperInjectsWithoutClobber(t *testing.T) {
	var gotSession, gotUA string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotSession = r.Header.Get("x-opencode-session")
		gotUA = r.Header.Get("User-Agent")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	rt := headerRoundTripper{
		base:    http.DefaultTransport,
		headers: map[string]string{"x-opencode-session": "sess-1", "User-Agent": "artemisia"},
	}
	client := &http.Client{Transport: rt}

	req, err := http.NewRequest(http.MethodPost, srv.URL, nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "provider-ua")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	resp.Body.Close()

	if gotSession != "sess-1" {
		t.Fatalf("session header = %q, want sess-1", gotSession)
	}
	if gotUA != "provider-ua" {
		t.Fatalf("existing User-Agent was clobbered: %q", gotUA)
	}
	if req.Header.Get("x-opencode-session") != "" {
		t.Fatal("caller's request was mutated")
	}
}
