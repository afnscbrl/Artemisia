package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
)

func TestRolesCookieJarExtractAndReplay(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		user := r.URL.Query().Get("user")
		http.SetCookie(w, &http.Cookie{Name: "sid", Value: "cookie-" + user, Path: "/"})
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"token":"token-%s"}`, user)
	})
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("sid")
		if err != nil {
			http.Error(w, "no cookie", http.StatusUnauthorized)
			return
		}
		fmt.Fprintf(w, "cookie=%s", c.Value)
	})
	mux.HandleFunc("/needs-token", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer token-A" {
			http.Error(w, "bad token", http.StatusForbidden)
			return
		}
		fmt.Fprint(w, "authorized")
	})
	mux.HandleFunc("/authz", func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("sid")
		if c != nil && strings.HasSuffix(c.Value, "B") {
			fmt.Fprint(w, `{"tenant":"B-secret-row"}`)
			return
		}
		fmt.Fprint(w, `{"tenant":"A-secret-row"}`)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	roles, err := newRoleStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := roles.set("A", nil, nil); err != nil {
		t.Fatal(err)
	}
	if err := roles.set("B", nil, nil); err != nil {
		t.Fatal(err)
	}
	tl := newHTTPRequestTool(filepath.Join(dir, "http"), nil, roles, "")

	call := func(raw string) string {
		t.Helper()
		res, err := tl.Call(context.Background(), json.RawMessage(raw), nil)
		if err != nil {
			t.Fatal(err)
		}
		if res.IsError {
			t.Fatalf("tool error: %s", res.Flatten())
		}
		return res.Flatten()
	}

	login := fmt.Sprintf(`{"url":%q,"role":"A","extract":{"token":{"from":"json","path":"token"}}}`, srv.URL+"/login?user=A")
	out := call(login)
	if !strings.Contains(out, "saved variables: token") {
		t.Fatalf("extract not reported: %s", out)
	}
	if got := roles.get("A").Vars["token"]; got != "token-A" {
		t.Fatalf("token var = %q", got)
	}

	who := call(fmt.Sprintf(`{"url":%q,"role":"A"}`, srv.URL+"/whoami"))
	if !strings.Contains(who, "cookie=cookie-A") {
		t.Fatalf("cookie jar not replayed: %s", who)
	}

	need := call(fmt.Sprintf(`{"url":%q,"role":"A","headers":{"Authorization":"Bearer {{token}}"}}`, srv.URL+"/needs-token"))
	if !strings.Contains(need, "authorized") {
		t.Fatalf("variable interpolation failed: %s", need)
	}

	// Give role B its own cookie jar before comparing authorization behavior.
	call(fmt.Sprintf(`{"url":%q,"role":"B"}`, srv.URL+"/login?user=B"))

	replay := newReplayAcrossTool(filepath.Join(dir, "http"), nil, roles, "")
	res, err := replay.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"url":%q,"roles":["A","B"]}`, srv.URL+"/authz")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("replay error: %s", res.Flatten())
	}
	var parsed struct {
		Results []struct {
			Role       string `json:"role"`
			Status     string `json:"status"`
			BodySHA256 string `json:"body_sha256"`
			Saved      string `json:"saved"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &parsed); err != nil {
		t.Fatalf("replay output is not JSON: %v\n%s", err, res.Flatten())
	}
	if len(parsed.Results) != 2 {
		t.Fatalf("results = %d", len(parsed.Results))
	}
	if parsed.Results[0].BodySHA256 == parsed.Results[1].BodySHA256 {
		t.Fatalf("authorization diff collapsed: %+v", parsed.Results)
	}
	if parsed.Results[0].Saved == "" || parsed.Results[1].Saved == "" {
		t.Fatalf("replay exchanges were not saved: %+v", parsed.Results)
	}
}

func TestManageSessionDoesNotEchoSecrets(t *testing.T) {
	dir := t.TempDir()
	roles, err := newRoleStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	tl := newManageSessionTool(roles)
	if res, err := tl.Call(context.Background(), json.RawMessage(`{"action":"set","role":"A","headers":{"Authorization":"Bearer super-secret"},"vars":{"tenant":"42"}}`), nil); err != nil || res.IsError {
		t.Fatalf("set: err=%v res=%s", err, res.Flatten())
	}
	res, err := tl.Call(context.Background(), json.RawMessage(`{"action":"list"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	out := res.Flatten()
	if strings.Contains(out, "super-secret") {
		t.Fatalf("secret leaked in ManageSession output: %s", out)
	}
	if !strings.Contains(out, "Authorization") || !strings.Contains(out, "tenant") {
		t.Fatalf("summary missing keys: %s", out)
	}
}

func TestFindingGateRejectsAccessControlWithoutSecondRole(t *testing.T) {
	store := newTestFindingStore(t)
	tl := newRecordFindingTool(store, nil)
	raw := `{"title":"IDOR","severity":"high","description":"cross-tenant","file":"a.go","line":1,"vulnclass":"idor","evidence":"user B read user A row","proof_basis":"executed","request":"GET /users/1","response":"200"}`
	res, err := tl.Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("access-control finding without second_role was accepted")
	}
	raw = `{"title":"IDOR","severity":"high","description":"cross-tenant","file":"a.go","line":1,"vulnclass":"idor","evidence":"user B read user A row","proof_basis":"executed","request":"GET /users/1","response":"200","second_role":true}`
	res, err = tl.Call(context.Background(), json.RawMessage(raw), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("valid access-control finding rejected: %s", res.Flatten())
	}
}

func TestReplayAcrossSavedExchangeUsesRoleCredentials(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/who", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "auth="+r.Header.Get("Authorization"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	dir := t.TempDir()
	roles, err := newRoleStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := roles.set("A", map[string]string{"Authorization": "Bearer A"}, nil); err != nil {
		t.Fatal(err)
	}
	if err := roles.set("B", map[string]string{"Authorization": "Bearer B"}, nil); err != nil {
		t.Fatal(err)
	}
	httpTool := newHTTPRequestTool(filepath.Join(dir, "http"), nil, roles, "")
	res, err := httpTool.Call(context.Background(), json.RawMessage(fmt.Sprintf(`{"url":%q,"role":"A"}`, srv.URL+"/who")), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("http tool: %s", res.Flatten())
	}
	out := res.Flatten()
	const marker = "<full exchange: "
	idx := strings.Index(out, marker)
	if idx < 0 {
		t.Fatalf("exchange path missing: %s", out)
	}
	saved := strings.TrimSuffix(out[idx+len(marker):], ">")
	saved = strings.TrimSpace(strings.SplitN(saved, "\n", 2)[0])

	replay := newReplayAcrossTool(filepath.Join(dir, "http"), nil, roles, "")
	raw, _ := json.Marshal(map[string]any{"exchange": saved, "roles": []string{"A", "B"}})
	res, err = replay.Call(context.Background(), raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("replay: %s", res.Flatten())
	}
	var parsed struct {
		Results []struct {
			Role       string `json:"role"`
			BodySHA256 string `json:"body_sha256"`
		} `json:"results"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &parsed); err != nil {
		t.Fatalf("replay output: %v\n%s", err, res.Flatten())
	}
	if len(parsed.Results) != 2 || parsed.Results[0].BodySHA256 == parsed.Results[1].BodySHA256 {
		t.Fatalf("replay-as did not use different role credentials: %+v", parsed.Results)
	}
}
