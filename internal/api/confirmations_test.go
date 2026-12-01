package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/myjnathan/agentgate/internal/api"
	"github.com/myjnathan/agentgate/internal/audit"
	"github.com/myjnathan/agentgate/internal/auth"
	"github.com/myjnathan/agentgate/internal/secretbox"
	"github.com/myjnathan/agentgate/internal/seed"
	"github.com/myjnathan/agentgate/internal/store"
	"github.com/myjnathan/agentgate/internal/toolrisk"
)

// setupConfirmationsAPI builds an API server with its own
// confirmation store (backlog F41) and returns the server, the
// admin/employee sessions, the store, the auth service and the state,
// so the test can seed pending records exactly as the MCP server
// would and mint real agent tokens for the /mine endpoints.
func setupConfirmationsAPI(t *testing.T) (*httptest.Server, string, string, *toolrisk.Confirmations, *auth.Service, *store.Store) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.New(dir)
	if err != nil {
		t.Fatal(err)
	}
	box, _ := secretbox.New("test-master-key-123456")
	au := auth.New(st)
	if err := seed.Demo(st, box, "http://127.0.0.1:9"); err != nil {
		t.Fatal(err)
	}
	al, err := audit.Open(filepath.Join(dir, "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	rest := api.New(st, au, box, al)
	confirms := toolrisk.New(toolrisk.DefaultTTL)
	rest.SetConfirmations(confirms)
	mux := http.NewServeMux()
	rest.Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, loginAs(t, srv.URL, "admin", "agentgate-admin"),
		loginAs(t, srv.URL, "lixiaofeng", "demo12345"), confirms, au, st
}

// mintAgentToken issues a real agent token for a seed user via the
// device-code flow (the path ag-setup uses) and returns the plain
// token plus its record id, so the test can bind confirmation
// records to a token ResolveToken accepts.
func mintAgentToken(t *testing.T, au *auth.Service, st *store.Store, username string, tier store.Tier) (plain, tokenID string) {
	t.Helper()
	var user *store.User
	st.Read(func(s *store.State) {
		for _, u := range s.Users {
			if u.Username == username {
				cp := *u
				user = &cp
			}
		}
	})
	if user == nil {
		t.Fatalf("seed user %q not found", username)
	}
	dc := au.StartDeviceCode("workbuddy", tier)
	if _, _, err := au.ApproveDeviceCode(dc.Code, user, "test device"); err != nil {
		t.Fatal(err)
	}
	_, plain = au.PollDeviceCode(dc.Code, dc.Secret)
	if plain == "" {
		t.Fatal("no token issued")
	}
	tok, _, ok := au.ResolveToken(plain)
	if !ok {
		t.Fatal("minted token does not resolve")
	}
	return plain, tok.ID
}

// F41 slice 1: the admin confirmation queue — list, approve, deny —
// and its guards (employee forbidden, non-pending rejected, unknown
// id rejected). The execution side (approve -> retry once) is covered
// by the MCP tests, which share the same store shape.
func TestToolConfirmationsQueue(t *testing.T) {
	srv, adminSess, empSess, confirms, _, _ := setupConfirmationsAPI(t)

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

	// Two pending records, as the MCP gate would create them.
	fp1 := toolrisk.FingerprintArgs(map[string]any{"employee_id": "lixiaofeng", "days": 1})
	rec1, _ := confirms.CreateOrReuse("rest.submit_request", "tok1", "lixiaofeng", toolrisk.RiskWrite, fp1)
	fp2 := toolrisk.FingerprintArgs(map[string]any{})
	rec2, _ := confirms.CreateOrReuse("ops.restart_service", "tok2", "chenjing", toolrisk.RiskExec, fp2)

	// Employee may not see the queue.
	if code, _ := call("GET", "/api/tool-confirmations", empSess, nil); code != 403 {
		t.Fatalf("employee list confirmations: got %d, want 403", code)
	}
	code, listed := call("GET", "/api/tool-confirmations", adminSess, nil)
	if code != 200 {
		t.Fatalf("list confirmations: got %d, want 200", code)
	}
	items, _ := listed["confirmations"].([]any)
	if len(items) != 2 {
		t.Fatalf("queue length = %d, want 2", len(items))
	}
	byID := map[string]map[string]any{}
	for _, x := range items {
		m, _ := x.(map[string]any)
		byID[m["id"].(string)] = m
		// The view carries the fingerprint, never the arguments.
		if m["args_fingerprint"] == "" {
			t.Fatalf("confirmation %s missing args_fingerprint", m["id"])
		}
		if _, hasArgs := m["arguments"]; hasArgs {
			t.Fatalf("confirmation view must not carry arguments")
		}
		if m["status"] != "pending" {
			t.Fatalf("confirmation %s status = %v, want pending", m["id"], m["status"])
		}
	}
	if byID[rec1.ID]["tool"] != "rest.submit_request" || byID[rec1.ID]["risk"] != "write" {
		t.Fatalf("rec1 view = %v, want rest.submit_request/write", byID[rec1.ID])
	}
	if byID[rec2.ID]["risk"] != "exec" {
		t.Fatalf("rec2 view = %v, want exec", byID[rec2.ID])
	}

	// Employee may not decide.
	if code, _ := call("POST", "/api/tool-confirmations/"+rec1.ID+"/approve", empSess, nil); code != 403 {
		t.Fatalf("employee approve: got %d, want 403", code)
	}
	// Unknown id.
	if code, _ := call("POST", "/api/tool-confirmations/tc_nope/approve", adminSess, nil); code != 400 {
		t.Fatalf("approve unknown: got %d, want 400", code)
	}
	// Approve rec1, deny rec2.
	code, out := call("POST", "/api/tool-confirmations/"+rec1.ID+"/approve", adminSess, map[string]any{"note": "ok"})
	if code != 200 {
		t.Fatalf("approve: got %d (%v), want 200", code, out)
	}
	conf, _ := out["confirmation"].(map[string]any)
	if conf["status"] != "approved" || conf["decided_by"] != "admin" {
		t.Fatalf("approved view = %v, want approved by admin", conf)
	}
	if code, _ := call("POST", "/api/tool-confirmations/"+rec1.ID+"/approve", adminSess, nil); code != 400 {
		t.Fatalf("approve twice: got %d, want 400", code)
	}
	code, out = call("POST", "/api/tool-confirmations/"+rec2.ID+"/deny", adminSess, map[string]any{"note": "too risky"})
	if code != 200 {
		t.Fatalf("deny: got %d (%v), want 200", code, out)
	}
	conf, _ = out["confirmation"].(map[string]any)
	if conf["status"] != "denied" {
		t.Fatalf("denied view = %v, want denied", conf)
	}
	// The queue now shows both decided records.
	_, listed = call("GET", "/api/tool-confirmations", adminSess, nil)
	items, _ = listed["confirmations"].([]any)
	states := map[string]string{}
	for _, x := range items {
		m, _ := x.(map[string]any)
		states[m["id"].(string)] = m["status"].(string)
	}
	if states[rec1.ID] != "approved" || states[rec2.ID] != "denied" {
		t.Fatalf("queue states = %v, want approved + denied", states)
	}
}

// F41 slice 2: the employee channel — /mine lists only the caller's
// own pending records (by token, or by actor for a web session),
// and /mine/{id}/approve|deny only decides records the caller owns.
// Decisions are audited with channel "employee".
func TestToolConfirmationsMine(t *testing.T) {
	srv, adminSess, empSess, confirms, au, st := setupConfirmationsAPI(t)
	lixTok, lixTokID := mintAgentToken(t, au, st, "lixiaofeng", store.TierBYOA)
	chenTok, chenTokID := mintAgentToken(t, au, st, "chenjing", store.TierManaged)

	call := func(method, path, auth string, body any) (int, map[string]any) {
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
		if auth != "" {
			req.Header.Set("Authorization", "Bearer "+auth)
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
	mineIDs := func(auth string) []string {
		t.Helper()
		code, out := call("GET", "/api/tool-confirmations/mine", auth, nil)
		if code != 200 {
			t.Fatalf("GET /mine: got %d (%v), want 200", code, out)
		}
		items, _ := out["confirmations"].([]any)
		ids := []string{}
		for _, x := range items {
			m, _ := x.(map[string]any)
			ids = append(ids, m["id"].(string))
			if m["status"] != "pending" {
				t.Fatalf("mine record %s status = %v, want pending", m["id"], m["status"])
			}
		}
		return ids
	}

	fp1 := toolrisk.FingerprintArgs(map[string]any{"employee_id": "lixiaofeng", "days": 1})
	rec1, _ := confirms.CreateOrReuse("rest.submit_request", lixTokID, "lixiaofeng", toolrisk.RiskWrite, fp1)
	fp2 := toolrisk.FingerprintArgs(map[string]any{})
	rec2, _ := confirms.CreateOrReuse("ops.restart_service", chenTokID, "chenjing", toolrisk.RiskExec, fp2)

	// No auth at all.
	if code, _ := call("GET", "/api/tool-confirmations/mine", "", nil); code != 401 {
		t.Fatalf("mine without auth: got %d, want 401", code)
	}
	// Each token sees only its own pending record.
	if got := mineIDs(lixTok); len(got) != 1 || got[0] != rec1.ID {
		t.Fatalf("lix mine = %v, want [%s]", got, rec1.ID)
	}
	if got := mineIDs(chenTok); len(got) != 1 || got[0] != rec2.ID {
		t.Fatalf("chen mine = %v, want [%s]", got, rec2.ID)
	}
	// A web session sees its own actor's records.
	if got := mineIDs(empSess); len(got) != 1 || got[0] != rec1.ID {
		t.Fatalf("employee session mine = %v, want [%s]", got, rec1.ID)
	}

	// Cross-token decision is forbidden, not just invisible.
	if code, _ := call("POST", "/api/tool-confirmations/mine/"+rec1.ID+"/approve", chenTok, nil); code != 403 {
		t.Fatalf("cross-token approve: got %d, want 403", code)
	}
	if code, _ := call("POST", "/api/tool-confirmations/mine/tc_nope/approve", lixTok, nil); code != 400 {
		t.Fatalf("approve unknown via mine: got %d, want 400", code)
	}
	// The owner approves their own call with the agent token.
	code, out := call("POST", "/api/tool-confirmations/mine/"+rec1.ID+"/approve", lixTok, map[string]any{"note": "yes, mine"})
	if code != 200 {
		t.Fatalf("owner approve via mine: got %d (%v), want 200", code, out)
	}
	conf, _ := out["confirmation"].(map[string]any)
	if conf["status"] != "approved" || conf["decided_by"] != "lixiaofeng" {
		t.Fatalf("mine approved view = %v, want approved by lixiaofeng", conf)
	}
	// Decided records leave the mine list (pending only).
	if got := mineIDs(lixTok); len(got) != 0 {
		t.Fatalf("lix mine after approve = %v, want []", got)
	}
	// Approving again fails: no longer pending.
	if code, _ := call("POST", "/api/tool-confirmations/mine/"+rec1.ID+"/approve", lixTok, nil); code != 400 {
		t.Fatalf("approve twice via mine: got %d, want 400", code)
	}
	// The other owner denies theirs.
	code, out = call("POST", "/api/tool-confirmations/mine/"+rec2.ID+"/deny", chenTok, map[string]any{"note": "no"})
	if code != 200 {
		t.Fatalf("owner deny via mine: got %d (%v), want 200", code, out)
	}
	conf, _ = out["confirmation"].(map[string]any)
	if conf["status"] != "denied" {
		t.Fatalf("mine denied view = %v, want denied", conf)
	}
	// Both decisions are audited with channel "employee", distinct
	// from admin-queue decisions.
	code, aud := call("GET", "/api/audit?kind=tool_call", adminSess, nil)
	if code != 200 {
		t.Fatalf("query audit: got %d, want 200", code)
	}
	events, _ := aud["events"].([]any)
	channelByAction := map[string]string{}
	for _, x := range events {
		m, _ := x.(map[string]any)
		d, _ := m["detail"].(map[string]any)
		if d["confirmation_id"] == rec1.ID && m["action"] == "tool_confirmation_approved" {
			channelByAction["approved"] = d["channel"].(string)
		}
		if d["confirmation_id"] == rec2.ID && m["action"] == "tool_confirmation_denied" {
			channelByAction["denied"] = d["channel"].(string)
		}
	}
	if channelByAction["approved"] != "employee" || channelByAction["denied"] != "employee" {
		t.Fatalf("audit channels = %v, want employee for both", channelByAction)
	}
}
