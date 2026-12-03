package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// Shadow AI discovery (backlog F43 slice 1): the heartbeat's
// shadow report lands on the terminal record, and GET
// /api/shadow-agents lists only unmanaged detections — the enrolled
// agent itself never shows up, and an agent that gets enrolled
// disappears from the list.
func TestShadowAgents(t *testing.T) {
	srv, _, adminSess, empSess := setupTokensAPI(t)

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
	mintToken := func(agent, tier string) string {
		t.Helper()
		_, start := call("POST", "/api/setup/device/start", "", map[string]any{"agent_type": agent, "tier": tier})
		code, _ := start["code"].(string)
		secret, _ := start["secret"].(string)
		if code == "" || secret == "" {
			t.Fatalf("device start failed: %v", start)
		}
		if s, _ := call("POST", "/api/device/approve", empSess, map[string]any{"code": code, "device_name": "test"}); s != 200 {
			t.Fatalf("device approve: got %d", s)
		}
		_, poll := call("POST", "/api/setup/device/poll", "", map[string]any{"code": code, "secret": secret})
		tok, _ := poll["token"].(string)
		if tok == "" {
			t.Fatalf("device poll returned no token: %v", poll)
		}
		return tok
	}
	heartbeat := func(tok string, shadow []map[string]any) (int, map[string]any) {
		t.Helper()
		hb := map[string]any{"version": "0.1.0", "config_hash": "ab" + strings.Repeat("ab", 31),
			"plugins": []string{}, "guard_applied": true, "os": "linux"}
		if shadow != nil {
			hb["shadow_agents"] = shadow
		}
		return call("POST", "/api/terminals/heartbeat", tok, hb)
	}
	rows := func(out map[string]any) []any {
		list, _ := out["shadow_agents"].([]any)
		if list == nil {
			return []any{}
		}
		return list
	}

	tokDSH := mintToken("dsh", "byoa")
	s, hb := heartbeat(tokDSH, []map[string]any{
		{"agent_id": "claude-code", "name": "Claude Code", "evidence": "install"},
	})
	if s != 200 {
		t.Fatalf("heartbeat with shadow report: got %d: %v", s, hb)
	}
	termID, _ := hb["terminal_id"].(string)
	if termID == "" {
		t.Fatalf("heartbeat must return a terminal id: %v", hb)
	}

	// The unmanaged detection is listed; the summary counts it.
	s, list := call("GET", "/api/shadow-agents", adminSess, nil)
	if s != 200 {
		t.Fatalf("list shadow agents: got %d: %v", s, list)
	}
	got := rows(list)
	if len(got) != 1 {
		t.Fatalf("want 1 unmanaged detection, got %v", list)
	}
	row, _ := got[0].(map[string]any)
	if row["agent_id"] != "claude-code" || row["username"] != "lixiaofeng" ||
		row["terminal_id"] != termID || row["terminal_agent_type"] != "dsh" ||
		row["evidence"] != "install" {
		t.Fatalf("unexpected shadow row: %v", row)
	}
	byAgent, _ := list["by_agent"].([]any)
	if len(byAgent) != 1 {
		t.Fatalf("want 1 by_agent count, got %v", list["by_agent"])
	}

	// The terminal detail carries the stored report.
	s, one := call("GET", "/api/terminals/"+termID, adminSess, nil)
	if s != 200 {
		t.Fatalf("terminal detail: got %d: %v", s, one)
	}
	stored, _ := one["shadow_agents"].([]any)
	if len(stored) != 1 {
		t.Fatalf("terminal must store 1 shadow detection, got %v", one["shadow_agents"])
	}

	// Filters: another agent id finds nothing; the seeded
	// department matches.
	s, list = call("GET", "/api/shadow-agents?agent_id=codex", adminSess, nil)
	if s != 200 || len(rows(list)) != 0 {
		t.Fatalf("agent filter must find no codex rows: %d %v", s, list)
	}
	s, list = call("GET", "/api/shadow-agents?department=%E7%A0%94%E5%8F%91%E9%83%A8", adminSess, nil)
	if s != 200 || len(rows(list)) != 1 {
		t.Fatalf("department filter must find the row: %d %v", s, list)
	}
	// Employees cannot list shadow agents.
	if s, _ := call("GET", "/api/shadow-agents", empSess, nil); s != 403 {
		t.Fatalf("employee listing shadow agents: got %d, want 403", s)
	}

	// A self-detection (the enrolled agent itself) is managed and
	// never listed; the known claude-code detection stays listed
	// and is not re-audited.
	s, _ = heartbeat(tokDSH, []map[string]any{
		{"agent_id": "dsh", "name": "DSH", "evidence": "install+process"},
		{"agent_id": "claude-code", "name": "Claude Code", "evidence": "install"},
	})
	if s != 200 {
		t.Fatalf("heartbeat with self-detection: got %d", s)
	}
	s, list = call("GET", "/api/shadow-agents", adminSess, nil)
	if s != 200 || len(rows(list)) != 1 {
		t.Fatalf("self-detection must stay out of the list: %d %v", s, list)
	}

	// First sighting is audited once.
	s, auditOut := call("GET", "/api/audit?kind=terminal", adminSess, nil)
	if s != 200 {
		t.Fatalf("audit list: got %d: %v", s, auditOut)
	}
	n := 0
	for _, e := range auditOut["events"].([]any) {
		if ev, ok := e.(map[string]any); ok && ev["action"] == "shadow_agent_detected" {
			n++
			if ev["detail"] == nil {
				t.Fatal("shadow_agent_detected must carry a detail")
			}
		}
	}
	if n != 1 {
		t.Fatalf("first sighting must be audited exactly once, got %d", n)
	}

	// Enrolling the detected agent makes it managed: it disappears
	// from the unmanaged list.
	tokClaude := mintToken("claude-code", "byoa")
	if s, _ := heartbeat(tokClaude, nil); s != 200 {
		t.Fatalf("enrolling heartbeat: got %d", s)
	}
	s, list = call("GET", "/api/shadow-agents", adminSess, nil)
	if s != 200 || len(rows(list)) != 0 {
		t.Fatalf("enrolled agent must leave the unmanaged list: %d %v", s, list)
	}

	// A malformed shadow report is rejected by the heartbeat.
	if s, _ := heartbeat(tokDSH, []map[string]any{
		{"agent_id": "codex", "name": "Codex", "evidence": "hearsay"},
	}); s != 400 {
		t.Fatalf("bad shadow evidence: got %d, want 400", s)
	}
}

// Shadow AI discovery (backlog F43 slice 2): an admin can mark a
// detection as a false positive (it leaves the unmanaged list and
// shows under "dismissed" until restored), and the first sighting
// is an alertable event. Dismissing a managed (self) detection is
// a 404 — it was never a shadow row.
func TestShadowAgentsDismissRestore(t *testing.T) {
	srv, _, adminSess, empSess := setupTokensAPI(t)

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
	mintToken := func(agent, tier string) string {
		t.Helper()
		_, start := call("POST", "/api/setup/device/start", "", map[string]any{"agent_type": agent, "tier": tier})
		code, _ := start["code"].(string)
		secret, _ := start["secret"].(string)
		if s, _ := call("POST", "/api/device/approve", empSess, map[string]any{"code": code, "device_name": "test"}); s != 200 {
			t.Fatalf("device approve: got %d", s)
		}
		_, poll := call("POST", "/api/setup/device/poll", "", map[string]any{"code": code, "secret": secret})
		tok, _ := poll["token"].(string)
		if tok == "" {
			t.Fatalf("device poll returned no token: %v", poll)
		}
		return tok
	}
	rows := func(out map[string]any, key string) []any {
		list, _ := out[key].([]any)
		if list == nil {
			return []any{}
		}
		return list
	}
	auditCount := func(action string) int {
		t.Helper()
		s, out := call("GET", "/api/audit?kind=terminal", adminSess, nil)
		if s != 200 {
			t.Fatalf("audit list: got %d", s)
		}
		n := 0
		for _, e := range out["events"].([]any) {
			if ev, ok := e.(map[string]any); ok && ev["action"] == action {
				n++
			}
		}
		return n
	}

	tokDSH := mintToken("dsh", "byoa")
	hb := map[string]any{"version": "0.1.0", "config_hash": "ab" + strings.Repeat("ab", 31),
		"plugins": []string{}, "guard_applied": true, "os": "linux",
		"shadow_agents": []map[string]any{{"agent_id": "claude-code", "name": "Claude Code", "evidence": "install"}}}
	s, hbOut := call("POST", "/api/terminals/heartbeat", tokDSH, hb)
	if s != 200 {
		t.Fatalf("heartbeat with shadow report: got %d: %v", s, hbOut)
	}
	termID, _ := hbOut["terminal_id"].(string)
	if termID == "" {
		t.Fatalf("heartbeat must return a terminal id: %v", hbOut)
	}
	dismissBody := map[string]any{"terminal_id": termID, "agent_id": "claude-code", "reason": "测试机，误报"}

	// Only admins may dismiss; unknown rows and overlong reasons
	// are rejected.
	if s, _ := call("POST", "/api/shadow-agents/dismiss", empSess, dismissBody); s != 403 {
		t.Fatalf("employee dismiss: got %d, want 403", s)
	}
	if s, _ := call("POST", "/api/shadow-agents/dismiss", adminSess,
		map[string]any{"terminal_id": "term_nope", "agent_id": "claude-code"}); s != 404 {
		t.Fatalf("dismiss unknown terminal: got %d, want 404", s)
	}
	if s, _ := call("POST", "/api/shadow-agents/dismiss", adminSess,
		map[string]any{"terminal_id": termID, "agent_id": "codex"}); s != 404 {
		t.Fatalf("dismiss undetected agent: got %d, want 404", s)
	}
	if s, _ := call("POST", "/api/shadow-agents/dismiss", adminSess,
		map[string]any{"terminal_id": termID, "agent_id": "claude-code", "reason": strings.Repeat("x", 201)}); s != 400 {
		t.Fatalf("dismiss overlong reason: got %d, want 400", s)
	}

	// Dismiss: the row leaves the unmanaged list and shows under
	// "dismissed", live, with the admin and the reason.
	s, out := call("POST", "/api/shadow-agents/dismiss", adminSess, dismissBody)
	if s != 200 {
		t.Fatalf("dismiss: got %d: %v", s, out)
	}
	if out["already"] != false {
		t.Fatalf("first dismiss must report already=false: %v", out)
	}
	s, list := call("GET", "/api/shadow-agents", adminSess, nil)
	if s != 200 || len(rows(list, "shadow_agents")) != 0 {
		t.Fatalf("dismissed row must leave the list: %d %v", s, list)
	}
	dis := rows(list, "dismissed")
	if len(dis) != 1 {
		t.Fatalf("want 1 dismissed row, got %v", list["dismissed"])
	}
	drow, _ := dis[0].(map[string]any)
	if drow["agent_id"] != "claude-code" || drow["by"] != "admin" ||
		drow["reason"] != "测试机，误报" || drow["live"] != true {
		t.Fatalf("unexpected dismissed row: %v", drow)
	}
	if auditCount("shadow_agent_dismissed") != 1 {
		t.Fatalf("dismiss must be audited exactly once")
	}

	// Dismissing again is idempotent and does not re-audit.
	s, out = call("POST", "/api/shadow-agents/dismiss", adminSess, dismissBody)
	if s != 200 || out["already"] != true {
		t.Fatalf("second dismiss must be idempotent: %d %v", s, out)
	}
	if auditCount("shadow_agent_dismissed") != 1 {
		t.Fatalf("idempotent dismiss must not re-audit")
	}
	// A re-detection while dismissed stays hidden: the heartbeat
	// still reports the agent, the list still shows nothing.
	if s, _ := call("POST", "/api/terminals/heartbeat", tokDSH, hb); s != 200 {
		t.Fatalf("heartbeat while dismissed: got %d", s)
	}
	s, list = call("GET", "/api/shadow-agents", adminSess, nil)
	if s != 200 || len(rows(list, "shadow_agents")) != 0 || len(rows(list, "dismissed")) != 1 {
		t.Fatalf("re-detection while dismissed must stay hidden: %d %v", s, list)
	}

	// Only admins may restore; unknown marks are 404.
	restoreBody := map[string]any{"terminal_id": termID, "agent_id": "claude-code"}
	if s, _ := call("POST", "/api/shadow-agents/restore", empSess, restoreBody); s != 403 {
		t.Fatalf("employee restore: got %d, want 403", s)
	}
	if s, _ := call("POST", "/api/shadow-agents/restore", adminSess,
		map[string]any{"terminal_id": termID, "agent_id": "codex"}); s != 404 {
		t.Fatalf("restore unknown mark: got %d, want 404", s)
	}

	// Restore: the row returns to the unmanaged list and the
	// dismissed list empties.
	s, out = call("POST", "/api/shadow-agents/restore", adminSess, restoreBody)
	if s != 200 {
		t.Fatalf("restore: got %d: %v", s, out)
	}
	s, list = call("GET", "/api/shadow-agents", adminSess, nil)
	if s != 200 || len(rows(list, "shadow_agents")) != 1 || len(rows(list, "dismissed")) != 0 {
		t.Fatalf("restored row must return to the list: %d %v", s, list)
	}
	if auditCount("shadow_agent_restored") != 1 {
		t.Fatalf("restore must be audited exactly once")
	}

	// A managed (self) detection is not a shadow row: dismissing
	// it is a 404.
	hbSelf := map[string]any{"version": "0.1.0", "config_hash": "ab" + strings.Repeat("ab", 31),
		"plugins": []string{}, "guard_applied": true, "os": "linux",
		"shadow_agents": []map[string]any{{"agent_id": "dsh", "name": "DSH", "evidence": "install+process"}}}
	if s, _ := call("POST", "/api/terminals/heartbeat", tokDSH, hbSelf); s != 200 {
		t.Fatalf("heartbeat with self-detection: got %d", s)
	}
	if s, _ := call("POST", "/api/shadow-agents/dismiss", adminSess,
		map[string]any{"terminal_id": termID, "agent_id": "dsh"}); s != 404 {
		t.Fatalf("dismiss self-detection: got %d, want 404", s)
	}
}
