package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func TestChannelKeyExpiry(t *testing.T) {
	srv, _, adminSess, empSess := setupTokensAPI(t)

	call := func(method, path, sess string, body any) (int, map[string]any) {
		t.Helper()
		var buf *bytes.Buffer
		if body != nil {
			b, _ := json.Marshal(body)
			buf = bytes.NewBuffer(b)
		} else {
			buf = bytes.NewBuffer(nil)
		}
		req, _ := http.NewRequest(method, srv.URL+path, buf)
		req.Header.Set("Content-Type", "application/json")
		if sess != "" {
			req.Header.Set("Authorization", "Bearer "+sess)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&out)
		return resp.StatusCode, out
	}
	findChannel := func(listed map[string]any, id string) map[string]any {
		t.Helper()
		chans, _ := listed["channels"].([]any)
		for _, c := range chans {
			m, _ := c.(map[string]any)
			if m["id"] == id {
				return m
			}
		}
		t.Fatalf("channel %s not in list", id)
		return nil
	}

	// A key expiring in 5 days is urgent (<= 7d) and 5 days out.
	exp5 := time.Now().Add(5 * 24 * time.Hour).Format(time.RFC3339)
	code, created := call("POST", "/api/channels", adminSess, map[string]any{
		"name": "expiring-mock", "base_url": "https://llm.example.invalid/v1",
		"api_key": "sk-expiring-1", "models": []string{"mock-eco"},
		"key_expires_at": exp5})
	if code != 201 {
		t.Fatalf("create channel with expiry: got %d (%v), want 201", code, created)
	}
	id, _ := created["id"].(string)
	_, listed := call("GET", "/api/channels", adminSess, nil)
	ch := findChannel(listed, id)
	keys, _ := ch["keys"].([]any)
	if len(keys) != 1 {
		t.Fatalf("keys = %d, want 1", len(keys))
	}
	k := keys[0].(map[string]any)
	if k["status"] != "urgent" {
		t.Errorf("key status = %v, want urgent", k["status"])
	}
	if d, _ := k["days_left"].(float64); d != 5 {
		t.Errorf("days_left = %v, want 5", k["days_left"])
	}
	if k["expires_at"] == nil || k["created_at"] == nil {
		t.Errorf("expires_at/created_at missing in key view: %v", k)
	}

	// Expiry validation: a past date and a malformed date are 400,
	// with the same error strings the UI already localises.
	if code, _ := call("POST", "/api/channels", adminSess, map[string]any{
		"name": "bad-exp", "base_url": "https://llm.example.invalid/v1",
		"api_key": "sk-bad-1", "key_expires_at": time.Now().Add(-time.Hour).Format(time.RFC3339)}); code != 400 {
		t.Errorf("past expiry on create: got %d, want 400", code)
	}
	if code, _ := call("POST", "/api/channels", adminSess, map[string]any{
		"name": "bad-exp2", "base_url": "https://llm.example.invalid/v1",
		"api_key": "sk-bad-2", "key_expires_at": "tomorrow"}); code != 400 {
		t.Errorf("malformed expiry on create: got %d, want 400", code)
	}

	// Employees may not run the sweep.
	if code, _ := call("POST", "/api/keylife/check", empSess, nil); code != 403 {
		t.Errorf("employee keylife check: got %d, want 403", code)
	}

	// First sweep reminds once (7d level for the 5-day key); the
	// second sweep is quiet — the reminder level is persisted.
	code, out := call("POST", "/api/keylife/check", adminSess, nil)
	if code != 200 || out["reminded"] != float64(1) {
		t.Fatalf("first keylife check: code %d reminded %v, want 200/1", code, out["reminded"])
	}
	code, out = call("POST", "/api/keylife/check", adminSess, nil)
	if code != 200 || out["reminded"] != float64(0) {
		t.Fatalf("second keylife check: code %d reminded %v, want 200/0", code, out["reminded"])
	}

	// The reminder is an audit event (which F5 turns into an alert).
	code, aud := call("GET", "/api/audit?kind=keylife", adminSess, nil)
	if code != 200 {
		t.Fatalf("audit query: got %d, want 200", code)
	}
	found := false
	if evs, ok := aud["events"].([]any); ok {
		for _, e := range evs {
			m, _ := e.(map[string]any)
			if m["action"] == "channel_key_expiring" {
				found = true
				if d, _ := m["detail"].(map[string]any); d["level"] != "7d" || d["masked"] == nil {
					t.Errorf("reminder event detail = %v, want level 7d + masked", d)
				}
			}
		}
	}
	if !found {
		t.Errorf("no channel_key_expiring event in audit: %v", aud)
	}

	// Setting a new expiry resets the reminder level: extending the
	// same key to 40 days clears the due reminder, and moving it to
	// 12 hours out reminds again at the 1d level.
	exp40 := time.Now().Add(40 * 24 * time.Hour).Format(time.RFC3339)
	if code, _ := call("POST", "/api/channels/"+id+"/keys/0/expires", adminSess,
		map[string]any{"expires_at": exp40}); code != 200 {
		t.Fatalf("set expiry 40d: got %d, want 200", code)
	}
	if _, out := call("POST", "/api/keylife/check", adminSess, nil); out["reminded"] != float64(0) {
		t.Errorf("check after extension to 40d: reminded %v, want 0", out["reminded"])
	}
	exp12h := time.Now().Add(12 * time.Hour).Format(time.RFC3339)
	if code, _ := call("POST", "/api/channels/"+id+"/keys/0/expires", adminSess,
		map[string]any{"expires_at": exp12h}); code != 200 {
		t.Fatalf("set expiry 12h: got %d, want 200", code)
	}
	if _, out := call("POST", "/api/keylife/check", adminSess, nil); out["reminded"] != float64(1) {
		t.Errorf("check at 12h left: reminded %v, want 1", out["reminded"])
	}
	_, listed = call("GET", "/api/channels", adminSess, nil)
	k = findChannel(listed, id)["keys"].([]any)[0].(map[string]any)
	if k["status"] != "urgent" {
		t.Errorf("key status at 12h = %v, want urgent", k["status"])
	}

	// Clearing the expiry removes the status; a past date is 400;
	// an unknown key index is 404.
	if code, _ := call("POST", "/api/channels/"+id+"/keys/0/expires", adminSess,
		map[string]any{"expires_at": nil}); code != 200 {
		t.Fatalf("clear expiry: got %d, want 200", code)
	}
	_, listed = call("GET", "/api/channels", adminSess, nil)
	k = findChannel(listed, id)["keys"].([]any)[0].(map[string]any)
	if k["status"] != "none" || k["expires_at"] != nil {
		t.Errorf("after clear: status %v expires_at %v, want none/nil", k["status"], k["expires_at"])
	}
	if code, _ := call("POST", "/api/channels/"+id+"/keys/0/expires", adminSess,
		map[string]any{"expires_at": time.Now().Add(-time.Hour).Format(time.RFC3339)}); code != 400 {
		t.Errorf("past expiry on set: got %d, want 400", code)
	}
	if code, _ := call("POST", "/api/channels/"+id+"/keys/9/expires", adminSess,
		map[string]any{"expires_at": exp40}); code != 404 {
		t.Errorf("unknown key index: got %d, want 404", code)
	}

	// Adding a key with its own expiry date works too.
	exp3 := time.Now().Add(3 * 24 * time.Hour).Format(time.RFC3339)
	if code, _ := call("POST", "/api/channels/"+id+"/keys", adminSess,
		map[string]any{"api_key": "sk-expiring-2", "expires_at": exp3}); code != 201 {
		t.Fatalf("add key with expiry: got %d, want 201", code)
	}
	_, listed = call("GET", "/api/channels", adminSess, nil)
	keys = findChannel(listed, id)["keys"].([]any)
	if len(keys) != 2 || keys[1].(map[string]any)["status"] != "urgent" {
		t.Errorf("second key status = %v, want urgent", keys[1])
	}
}
