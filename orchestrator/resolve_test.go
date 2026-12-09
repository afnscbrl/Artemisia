package orchestrator

import "testing"

func TestRetryAndResolveIntent(t *testing.T) {
	o := newSteerOrch(t, &fakeProvider{})
	o.mu.Lock()
	o.state.Intents = []Intent{
		{ID: "i-1", Summary: "blocked one", Status: StatusBlocked, Error: "boom", Result: "partial"},
		{ID: "i-2", Summary: "done one", Status: StatusDone},
	}
	o.mu.Unlock()

	if o.RetryIntent("i-2") {
		t.Fatal("retry should refuse a non-blocked intent")
	}
	if o.RetryIntent("missing") {
		t.Fatal("retry of an unknown intent should fail")
	}
	if !o.RetryIntent("i-1") {
		t.Fatal("retry of a blocked intent failed")
	}
	st := o.State()
	if st.Intents[0].Status != StatusPending || st.Intents[0].Error != "" || st.Intents[0].Result != "" {
		t.Fatalf("retry state = %+v", st.Intents[0])
	}

	o.mu.Lock()
	o.state.Intents[0].Status = StatusBlocked
	o.mu.Unlock()
	if !o.ResolveIntent("i-1", StatusDone) {
		t.Fatal("resolve as done failed")
	}
	if got := o.State().Intents[0].Status; got != StatusDone {
		t.Fatalf("status=%s, want done", got)
	}
	if o.ResolveIntent("i-1", StatusDone) {
		t.Fatal("resolving an already-done intent should fail")
	}
	if o.ResolveIntent("i-1", "bogus") {
		t.Fatal("invalid status should be rejected")
	}
}
