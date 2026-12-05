package api_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTerminalHeartbeatAndInventory(t *testing.T) {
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
		// The device code is approved by the employee the token
		// belongs to (lixiaofeng), not by the admin: approval binds
		// the token to the approving user.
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
	hb := func(tok, version string, extra map[string]any) (int, map[string]any) {
		body := map[string]any{"version": version, "config_hash": "abababababababababababababababababababababababababababababababab",
			"plugins": []string{}, "guard_applied": true, "os": "linux"}
		for k, v := range extra {
			body[k] = v
		}
		return call("POST", "/api/terminals/heartbeat", tok, body)
	}
	terminals := func(query string) []any {
		code, out := call("GET", "/api/terminals"+query, adminSess, nil)
		if code != 200 {
			t.Fatalf("list terminals %q: got %d %v", query, code, out)
		}
		list, _ := out["terminals"].([]any)
		return list
	}

	// The sidecar policy snapshot is served to any valid token.
	if code, _ := call("GET", "/api/sidecar/policy", "", nil); code != 401 {
		t.Fatalf("policy without auth: want 401, got %d", code)
	}
	code, pol := call("GET", "/api/sidecar/policy", empSess, nil)
	if code != 200 {
		t.Fatalf("policy: got %d %v", code, pol)
	}
	if pol["version"] == "" || pol["offline_max_level"] != "internal" {
		t.Fatalf("bad policy snapshot: %v", pol)
	}
	banned, _ := pol["banned_words"].([]any)
	found := false
	for _, w := range banned {
		if w == "test_sensitive" {
			found = true
		}
	}
	if !found {
		t.Fatalf("policy must carry the demo banned word, got %v", banned)
	}

	dshTok := mintToken("dsh", "byoa")
	ccTok := mintToken("claude-code", "byoa")

	// Validation: bad version and bad hash are rejected.
	if code, _ := hb(dshTok, "soon", nil); code != 400 {
		t.Fatalf("bad version: want 400, got %d", code)
	}
	if code, _ := hb(dshTok, "0.1.0", map[string]any{"config_hash": "zz"}); code != 400 {
		t.Fatalf("bad hash: want 400, got %d", code)
	}

	// First heartbeat registers the terminal: the seeded dsh policy
	// (min 0.1.0) passes, so no drift.
	code, out := hb(dshTok, "0.1.0", nil)
	if code != 200 {
		t.Fatalf("heartbeat: got %d %v", code, out)
	}
	termID, _ := out["terminal_id"].(string)
	if termID == "" || out["status"] != "online" {
		t.Fatalf("want registered online terminal, got %v", out)
	}
	if reasons, _ := out["drift_reasons"].([]any); len(reasons) != 0 {
		t.Fatalf("want no drift, got %v", reasons)
	}
	if code, _ := call("GET", "/api/terminals", empSess, nil); code != 403 {
		t.Fatalf("employee list: want 403, got %d", code)
	}
	list := terminals("")
	if len(list) != 1 {
		t.Fatalf("want 1 terminal, got %d", len(list))
	}
	code, one := call("GET", "/api/terminals/"+termID, adminSess, nil)
	if code != 200 || one["agent_type"] != "dsh" || one["username"] != "lixiaofeng" {
		t.Fatalf("detail: got %d %v", code, one)
	}
	if code, _ := call("GET", "/api/terminals/term_missing", adminSess, nil); code != 404 {
		t.Fatalf("missing terminal: want 404, got %d", code)
	}

	// A version below the policy minimum is drift.
	code, out = hb(dshTok, "0.0.9", nil)
	if code != 200 {
		t.Fatalf("drift heartbeat: got %d %v", code, out)
	}
	reasons, _ := out["drift_reasons"].([]any)
	if len(reasons) != 1 || reasons[0] != "version_below_minimum" {
		t.Fatalf("want [version_below_minimum], got %v", reasons)
	}
	if got := terminals("?drift=true"); len(got) != 1 {
		t.Fatalf("drift filter: want 1, got %d", len(got))
	}
	if got := terminals("?drift=false"); len(got) != 0 {
		t.Fatalf("no-drift filter: want 0, got %d", len(got))
	}
	if got := terminals("?version=0.0.9"); len(got) != 1 {
		t.Fatalf("version filter: want 1, got %d", len(got))
	}
	if got := terminals("?department=研发部"); len(got) != 1 {
		t.Fatalf("department filter: want 1, got %d", len(got))
	}
	if got := terminals("?department=注册部"); len(got) != 0 {
		t.Fatalf("other department filter: want 0, got %d", len(got))
	}
	if got := terminals("?status=online"); len(got) != 1 {
		t.Fatalf("status filter: want 1, got %d", len(got))
	}
	if got := terminals("?agent_type=claude-code"); len(got) != 0 {
		t.Fatalf("agent filter: want 0, got %d", len(got))
	}
	if code, _ := call("GET", "/api/terminals?status=bogus", adminSess, nil); code != 400 {
		t.Fatalf("bad status filter: want 400, got %d", code)
	}

	// An agent type with no policy never drifts, whatever it reports.
	if code, out := hb(ccTok, "0.0.1", nil); code != 200 {
		t.Fatalf("claude-code heartbeat: got %d %v", code, out)
	} else if reasons, _ := out["drift_reasons"].([]any); len(reasons) != 0 {
		t.Fatalf("no-policy agent must not drift, got %v", reasons)
	}

	// Fixing the version clears the drift, and the offline backfill
	// is audited with counts only.
	now := time.Now()
	code, out = hb(dshTok, "0.1.0", map[string]any{"offline": map[string]any{
		"events": 2, "blocked": 1, "unreachable": 1,
		"window_start": now.Add(-10 * time.Minute).Format(time.RFC3339),
		"window_end":   now.Format(time.RFC3339),
		"by_category":  map[string]int64{"banned_word": 1, "pii:email": 1},
	}})
	if code != 200 {
		t.Fatalf("backfill heartbeat: got %d %v", code, out)
	}
	if reasons, _ := out["drift_reasons"].([]any); len(reasons) != 0 {
		t.Fatalf("want drift cleared, got %v", reasons)
	}
	code, auditOut := call("GET", "/api/audit?kind=terminal", adminSess, nil)
	if code != 200 {
		t.Fatalf("audit query: got %d", code)
	}
	events, _ := auditOut["events"].([]any)
	seen := map[string]bool{}
	for _, e := range events {
		m, _ := e.(map[string]any)
		seen[m["action"].(string)] = true
	}
	for _, want := range []string{"terminal_registered", "terminal_drift", "terminal_drift_cleared", "terminal_offline_audit"} {
		if !seen[want] {
			t.Fatalf("want audit action %s in %v", want, seen)
		}
	}
	// The backfill detail carries counts, never content.
	for _, e := range events {
		m, _ := e.(map[string]any)
		if m["action"] == "terminal_offline_audit" {
			d, _ := m["detail"].(map[string]any)
			if d["events"] != "2" || d["blocked"] != "1" || d["unreachable"] != "1" {
				t.Fatalf("bad offline audit detail: %v", d)
			}
		}
	}

	// A session heartbeat (no token) falls back to the body's agent
	// type; the same (user, agent) key still upserts one record.
	if code, out := hb(adminSess, "1.2.3", map[string]any{"agent_type": "codex"}); code != 200 {
		t.Fatalf("session heartbeat: got %d %v", code, out)
	} else if out["terminal_id"] == termID {
		t.Fatalf("session heartbeat must be a different terminal record")
	}
	if got := terminals(""); len(got) != 3 {
		t.Fatalf("want 3 terminals (dsh, claude-code, codex), got %d", len(got))
	}
}

// TestTerminalHeartbeatPluginDrift covers the F38 heartbeat wiring:
// the same plugin evaluation as login approval runs on every
// heartbeat, drift reasons carry the plugin codes, and denylist
// unknown plugins come back in plugin_unknown.
func TestTerminalHeartbeatPluginDrift(t *testing.T) {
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
	hb := func(tok string, details []any) (int, map[string]any) {
		body := map[string]any{"version": "0.1.0",
			"config_hash":    "abababababababababababababababababababababababababababababababab",
			"plugins":        []string{},
			"plugin_details": details,
			"guard_applied":  true, "os": "linux"}
		return call("POST", "/api/terminals/heartbeat", tok, body)
	}
	hasReason := func(out map[string]any, want string) bool {
		reasons, _ := out["drift_reasons"].([]any)
		for _, r := range reasons {
			if r == want {
				return true
			}
		}
		return false
	}

	// Allowlist policy: only good-plugin.
	code, created := call("POST", "/api/plugin/policies", adminSess,
		map[string]any{"name": "allow", "mode": "allowlist",
			"scope": map[string]any{"level": "global"}, "action": "downgrade", "enabled": true,
			"rules": []any{map[string]any{"id": "good-plugin"}}})
	if code != 201 {
		t.Fatalf("create allowlist: got %d (%v)", code, created)
	}
	pol, _ := created["policy"].(map[string]any)
	allowID, _ := pol["id"].(string)

	tok := mintToken("dsh", "byoa")
	// Unlisted plugin drifts with plugin_not_allowed.
	code, out := hb(tok, []any{map[string]any{"id": "bad-plugin", "version": "1.0.0"}})
	if code != 200 {
		t.Fatalf("heartbeat: got %d (%v)", code, out)
	}
	if !hasReason(out, "plugin_not_allowed") {
		t.Errorf("drift reasons %v, want plugin_not_allowed", out["drift_reasons"])
	}
	// Listed plugin clears the drift.
	code, out = hb(tok, []any{map[string]any{"id": "good-plugin", "version": "1.0.0"}})
	if code != 200 {
		t.Fatalf("heartbeat: got %d (%v)", code, out)
	}
	if reasons, _ := out["drift_reasons"].([]any); len(reasons) != 0 {
		t.Errorf("drift reasons %v, want none after fix", reasons)
	}
	// Bad hash drifts with plugin_hash_mismatch (version matches).
	code, _ = call("PUT", "/api/plugin/policies/"+allowID, adminSess,
		map[string]any{"name": "allow", "mode": "allowlist",
			"scope": map[string]any{"level": "global"}, "action": "downgrade", "enabled": true,
			"rules": []any{map[string]any{"id": "good-plugin", "hash": strings.Repeat("a", 64)}}})
	if code != 200 {
		t.Fatalf("update policy: got %d", code)
	}
	code, out = hb(tok, []any{map[string]any{"id": "good-plugin", "version": "1.0.0", "hash": strings.Repeat("b", 64)}})
	if code != 200 {
		t.Fatalf("heartbeat: got %d (%v)", code, out)
	}
	if !hasReason(out, "plugin_hash_mismatch") {
		t.Errorf("drift reasons %v, want plugin_hash_mismatch", out["drift_reasons"])
	}
	// Switch to a denylist: an unknown plugin is allowed but
	// reported in plugin_unknown.
	code, _ = call("PUT", "/api/plugin/policies/"+allowID, adminSess,
		map[string]any{"name": "deny", "mode": "denylist",
			"scope": map[string]any{"level": "global"}, "action": "downgrade",
			"warn_unknown": true, "enabled": true,
			"rules": []any{map[string]any{"id": "bad-plugin"}}})
	if code != 200 {
		t.Fatalf("update policy: got %d", code)
	}
	code, out = hb(tok, []any{map[string]any{"id": "newthing", "version": "1.0.0"}})
	if code != 200 {
		t.Fatalf("heartbeat: got %d (%v)", code, out)
	}
	if reasons, _ := out["drift_reasons"].([]any); len(reasons) != 0 {
		t.Errorf("denylist unknown: drift reasons %v, want none", reasons)
	}
	unknown, _ := out["plugin_unknown"].([]any)
	if len(unknown) != 1 || unknown[0] != "newthing" {
		t.Errorf("plugin_unknown %v, want [newthing]", unknown)
	}
}

// TestTerminalHeartbeatPluginAction covers the F38 slice 2
// disposition ladder on heartbeats: a violating heartbeat sets the
// terminal's plugin action (visible in the receipt and the record),
// a clean heartbeat clears it (auto-remediation, audited), and
// unknown plugins alone sit at warn with their own audit event.
func TestTerminalHeartbeatPluginAction(t *testing.T) {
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
	hb := func(tok string, details []any) (int, map[string]any) {
		body := map[string]any{"version": "0.1.0",
			"config_hash":    "abababababababababababababababababababababababababababababababab",
			"plugins":        []string{},
			"plugin_details": details,
			"guard_applied":  true, "os": "linux"}
		return call("POST", "/api/terminals/heartbeat", tok, body)
	}
	auditActions := func() map[string]bool {
		code, out := call("GET", "/api/audit?kind=terminal", adminSess, nil)
		if code != 200 {
			t.Fatalf("audit query: got %d", code)
		}
		events, _ := out["events"].([]any)
		seen := map[string]bool{}
		for _, e := range events {
			m, _ := e.(map[string]any)
			seen[m["action"].(string)] = true
		}
		return seen
	}
	terminal := func() map[string]any {
		code, out := call("GET", "/api/terminals", adminSess, nil)
		if code != 200 {
			t.Fatalf("list terminals: got %d", code)
		}
		list, _ := out["terminals"].([]any)
		if len(list) != 1 {
			t.Fatalf("want 1 terminal, got %d", len(list))
		}
		rec, _ := list[0].(map[string]any)
		return rec
	}

	code, created := call("POST", "/api/plugin/policies", adminSess,
		map[string]any{"name": "allow", "mode": "allowlist",
			"scope": map[string]any{"level": "global"}, "action": "downgrade", "enabled": true,
			"rules": []any{map[string]any{"id": "good-plugin"}}})
	if code != 201 {
		t.Fatalf("create allowlist: got %d (%v)", code, created)
	}
	pol, _ := created["policy"].(map[string]any)
	allowID, _ := pol["id"].(string)

	tok := mintToken("dsh", "byoa")
	// Violating heartbeat: disposition downgrade, in the receipt
	// and on the record, with the action audited.
	code, out := hb(tok, []any{map[string]any{"id": "bad-plugin", "version": "1.0.0"}})
	if code != 200 {
		t.Fatalf("heartbeat: got %d (%v)", code, out)
	}
	if out["plugin_action"] != "downgrade" {
		t.Errorf("plugin_action %v, want downgrade", out["plugin_action"])
	}
	rec := terminal()
	if rec["plugin_action"] != "downgrade" {
		t.Errorf("record plugin_action %v, want downgrade", rec["plugin_action"])
	}
	reasons, _ := rec["plugin_reasons"].([]any)
	if len(reasons) != 1 || reasons[0] != "plugin_not_allowed" {
		t.Errorf("record plugin_reasons %v, want [plugin_not_allowed]", reasons)
	}
	if rec["plugin_action_at"] == nil {
		t.Errorf("record plugin_action_at missing")
	}
	if !auditActions()["terminal_plugin_action"] {
		t.Errorf("want terminal_plugin_action audited")
	}
	// Same disposition, same reasons: no new event is needed, but
	// the state stays put.
	if code, out := hb(tok, []any{map[string]any{"id": "bad-plugin", "version": "1.0.0"}}); code != 200 || out["plugin_action"] != "downgrade" {
		t.Fatalf("repeat heartbeat: got %d (%v)", code, out)
	}
	// Clean heartbeat: disposition clears on its own (remediation)
	// and the restore is audited.
	code, out = hb(tok, []any{map[string]any{"id": "good-plugin", "version": "1.0.0"}})
	if code != 200 {
		t.Fatalf("heartbeat: got %d (%v)", code, out)
	}
	if out["plugin_action"] != "" {
		t.Errorf("plugin_action %v, want empty after fix", out["plugin_action"])
	}
	if rec := terminal(); rec["plugin_action"] != nil && rec["plugin_action"] != "" || rec["plugin_action_at"] != nil {
		t.Errorf("record after fix %v, want action cleared", rec["plugin_action"])
	}
	if !auditActions()["terminal_plugin_remediated"] {
		t.Errorf("want terminal_plugin_remediated audited")
	}
	// Denylist: an unknown plugin alone sits at warn (allowed but
	// flagged) and gets its own audit event.
	code, _ = call("PUT", "/api/plugin/policies/"+allowID, adminSess,
		map[string]any{"name": "deny", "mode": "denylist",
			"scope": map[string]any{"level": "global"}, "action": "warn",
			"warn_unknown": true, "enabled": true,
			"rules": []any{map[string]any{"id": "bad-plugin"}}})
	if code != 200 {
		t.Fatalf("update policy: got %d", code)
	}
	code, out = hb(tok, []any{map[string]any{"id": "newthing", "version": "1.0.0"}})
	if code != 200 {
		t.Fatalf("heartbeat: got %d (%v)", code, out)
	}
	if out["plugin_action"] != "warn" {
		t.Errorf("plugin_action %v, want warn for unknown plugin", out["plugin_action"])
	}
	rec = terminal()
	if rec["plugin_action"] != "warn" {
		t.Errorf("record plugin_action %v, want warn", rec["plugin_action"])
	}
	unknown, _ := rec["plugin_unknown"].([]any)
	if len(unknown) != 1 || unknown[0] != "newthing" {
		t.Errorf("record plugin_unknown %v, want [newthing]", unknown)
	}
	if !auditActions()["terminal_plugin_unknown"] {
		t.Errorf("want terminal_plugin_unknown audited")
	}
}

func TestTerminalHeartbeatDirReads(t *testing.T) {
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

	// Register a confidential folder: the policy snapshot must
	// carry it — the same registry F18 indexes, so directory
	// access and the knowledge base cannot disagree on a level.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "note.md"), []byte("# 制度\n内容。\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if code, _ := call("POST", "/api/kb/folders", adminSess,
		map[string]any{"name": "测试机密文件夹", "path": dir, "level": "confidential"}); code != 201 {
		t.Fatalf("register folder: got %d", code)
	}
	code, pol := call("GET", "/api/sidecar/policy", empSess, nil)
	if code != 200 {
		t.Fatalf("policy: got %d %v", code, pol)
	}
	dirs, _ := pol["directories"].([]any)
	found := false
	for _, d := range dirs {
		m, _ := d.(map[string]any)
		if m["name"] == "测试机密文件夹" && m["level"] == "confidential" {
			found = true
		}
	}
	if !found {
		t.Fatalf("policy directories must carry the folder: %v", dirs)
	}

	tok := mintToken("dsh", "byoa")
	hash := strings.Repeat("ab", 32)
	reads := []any{
		map[string]any{"dir": "/srv/secret", "level": "secret", "decision": "deny", "registered": true},
		map[string]any{"dir": "/srv/conf", "level": "confidential", "decision": "summary", "registered": true},
		map[string]any{"dir": "/tmp", "level": "public", "decision": "allow", "registered": false},
	}
	code, out := call("POST", "/api/terminals/heartbeat", tok, map[string]any{
		"version": "0.1.0", "config_hash": hash,
		"plugins": []string{}, "guard_applied": true, "os": "linux",
		"dir_reads": reads})
	if code != 200 {
		t.Fatalf("heartbeat with dir reads: got %d %v", code, out)
	}
	// The heartbeat response echoes the token's tier: this is how
	// the sidecar learns its server-authoritative tier (F42).
	if out["tier"] != "byoa" {
		t.Fatalf("heartbeat tier: got %v, want byoa", out["tier"])
	}

	// Audit: the denial is its own action; allows and summaries
	// share terminal_dir_read. Detail carries dir/level/decision
	// only — never a file name or content.
	code, auditOut := call("GET", "/api/audit?kind=terminal", adminSess, nil)
	if code != 200 {
		t.Fatalf("audit query: got %d", code)
	}
	events, _ := auditOut["events"].([]any)
	var denied, read int
	for _, e := range events {
		m, _ := e.(map[string]any)
		switch m["action"] {
		case "terminal_dir_read_denied":
			denied++
			det, _ := m["detail"].(map[string]any)
			if det["dir"] != "/srv/secret" || det["level"] != "secret" ||
				det["decision"] != "deny" || det["registered"] != "true" {
				t.Errorf("denied detail: %v", det)
			}
		case "terminal_dir_read":
			read++
		}
	}
	if denied != 1 || read != 2 {
		t.Fatalf("want 1 denied + 2 reads audited, got %d + %d", denied, read)
	}

	// Validation: too many reads, bad level, bad decision.
	many := make([]any, 101)
	for i := range many {
		many[i] = map[string]any{"dir": "/tmp", "level": "public", "decision": "allow"}
	}
	base := map[string]any{"version": "0.1.0", "config_hash": hash, "dir_reads": many}
	if code, _ := call("POST", "/api/terminals/heartbeat", tok, base); code != 400 {
		t.Fatalf("101 dir reads: want 400, got %d", code)
	}
	base["dir_reads"] = []any{map[string]any{"dir": "/tmp", "level": "bogus", "decision": "allow"}}
	if code, _ := call("POST", "/api/terminals/heartbeat", tok, base); code != 400 {
		t.Fatalf("bad dir level: want 400, got %d", code)
	}
	base["dir_reads"] = []any{map[string]any{"dir": "/tmp", "level": "public", "decision": "maybe"}}
	if code, _ := call("POST", "/api/terminals/heartbeat", tok, base); code != 400 {
		t.Fatalf("bad dir decision: want 400, got %d", code)
	}
}

// F40 slice 1: version policy enforcement rides the heartbeat — a
// banned version drifts, an overdue upgrade drifts, a version in
// the grace period warns without drifting, and upgrading clears
// the drift on the next heartbeat (automatic remediation, no admin
// click).
func TestTerminalHeartbeatVersionPolicy(t *testing.T) {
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
	hb := func(tok, version string) (int, map[string]any) {
		return call("POST", "/api/terminals/heartbeat", tok,
			map[string]any{"version": version,
				"config_hash": "abababababababababababababababababababababababababababababababab",
				"plugins":     []string{}, "guard_applied": true, "os": "linux"})
	}
	hasCode := func(list []any, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}
	term := func() map[string]any {
		code, out := call("GET", "/api/terminals?agent_type=codex", adminSess, nil)
		if code != 200 {
			t.Fatalf("list terminals: got %d", code)
		}
		list, _ := out["terminals"].([]any)
		if len(list) != 1 {
			t.Fatalf("terminals = %d, want 1 codex terminal", len(list))
		}
		m, _ := list[0].(map[string]any)
		return m
	}
	// The list omits empty slices (omitempty): read a field as a
	// list with the two-value assertion, so missing reads as empty.
	fieldList := func(m map[string]any, key string) []any {
		l, _ := m[key].([]any)
		return l
	}

	tok := mintToken("codex", "byoa")
	if code, _ := call("POST", "/api/attestation/policies", adminSess,
		map[string]any{"agent_type": "codex", "min_version": "1.0.0",
			"blocked_versions": []string{"1.0.0"}}); code != 200 {
		t.Fatalf("create blocked policy: got %d", code)
	}
	// Banned version drifts on heartbeat.
	code, out := hb(tok, "1.0.0")
	if code != 200 {
		t.Fatalf("heartbeat banned: got %d %v", code, out)
	}
	reasons, _ := out["drift_reasons"].([]any)
	if !hasCode(reasons, "version_blocked") {
		t.Fatalf("heartbeat banned drift = %v, want version_blocked", reasons)
	}
	// Upgrading to an unbanned version clears the drift.
	code, out = hb(tok, "1.0.1")
	if code != 200 {
		t.Fatalf("heartbeat upgraded: got %d %v", code, out)
	}
	reasons, _ = out["drift_reasons"].([]any)
	if len(reasons) != 0 {
		t.Fatalf("heartbeat upgraded drift = %v, want empty", reasons)
	}
	if m := term(); len(fieldList(m, "drift_reasons")) != 0 {
		t.Fatalf("terminal drift = %v, want empty after upgrade", m["drift_reasons"])
	}
	// Grace period: below the minimum with a future deadline warns
	// without drifting, and the warning is stored on the record.
	if code, _ := call("POST", "/api/attestation/policies", adminSess,
		map[string]any{"agent_type": "codex", "min_version": "2.0.0",
			"min_version_deadline": "2999-01-01T00:00:00Z"}); code != 200 {
		t.Fatalf("create deadline policy: got %d", code)
	}
	code, out = hb(tok, "1.9.0")
	if code != 200 {
		t.Fatalf("heartbeat grace: got %d %v", code, out)
	}
	reasons, _ = out["drift_reasons"].([]any)
	warnings, _ := out["version_warnings"].([]any)
	if len(reasons) != 0 || !hasCode(warnings, "version_upgrade_due") {
		t.Fatalf("grace heartbeat drift=%v warnings=%v, want no drift + version_upgrade_due", reasons, warnings)
	}
	if m := term(); !hasCode(fieldList(m, "version_warnings"), "version_upgrade_due") {
		t.Fatalf("terminal warnings = %v, want version_upgrade_due", m["version_warnings"])
	}
	// Past deadline: the same version now drifts as overdue.
	if code, _ := call("POST", "/api/attestation/policies", adminSess,
		map[string]any{"agent_type": "codex", "min_version": "2.0.0",
			"min_version_deadline": "2000-01-01T00:00:00Z"}); code != 200 {
		t.Fatalf("create overdue policy: got %d", code)
	}
	code, out = hb(tok, "1.9.0")
	if code != 200 {
		t.Fatalf("heartbeat overdue: got %d %v", code, out)
	}
	reasons, _ = out["drift_reasons"].([]any)
	warnings, _ = out["version_warnings"].([]any)
	if !hasCode(reasons, "version_upgrade_overdue") || len(warnings) != 0 {
		t.Fatalf("overdue heartbeat drift=%v warnings=%v, want version_upgrade_overdue only", reasons, warnings)
	}
	// Upgrading to the minimum clears drift and warnings together.
	code, out = hb(tok, "2.0.0")
	if code != 200 {
		t.Fatalf("heartbeat final upgrade: got %d %v", code, out)
	}
	if len(out["drift_reasons"].([]any)) != 0 || len(out["version_warnings"].([]any)) != 0 {
		t.Fatalf("upgraded heartbeat = %v, want clean", out)
	}
	if code, _ := call("DELETE", "/api/attestation/policies/codex", adminSess, nil); code != 200 {
		t.Fatalf("delete version policy: got %d", code)
	}
}

// TestTerminalHeartbeatConfigBaseline covers the F40 slice 2 drift
// cycle end to end: a config change is flagged within one
// heartbeat, per key; fixing it clears the drift and the
// disposition on the next heartbeat; an old heartbeat that reports
// no config is unverified, never drifted.
func TestTerminalHeartbeatConfigBaseline(t *testing.T) {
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
	hb := func(tok string, config map[string]any) (int, map[string]any) {
		body := map[string]any{"version": "1.0.0",
			"config_hash": "abababababababababababababababababababababababababababababababab",
			"plugins":     []string{}, "guard_applied": true, "os": "linux"}
		if config != nil {
			body["config"] = config
		}
		return call("POST", "/api/terminals/heartbeat", tok, body)
	}
	hasCode := func(list []any, want string) bool {
		for _, v := range list {
			if v == want {
				return true
			}
		}
		return false
	}
	term := func() map[string]any {
		code, out := call("GET", "/api/terminals?agent_type=codex", adminSess, nil)
		if code != 200 {
			t.Fatalf("list terminals: got %d", code)
		}
		list, _ := out["terminals"].([]any)
		if len(list) != 1 {
			t.Fatalf("terminals = %d, want 1 codex terminal", len(list))
		}
		m, _ := list[0].(map[string]any)
		return m
	}
	fieldList := func(m map[string]any, key string) []any {
		l, _ := m[key].([]any)
		return l
	}

	tok := mintToken("codex", "byoa")
	if code, _ := call("POST", "/api/attestation/policies", adminSess,
		map[string]any{"agent_type": "codex",
			"config_assertions": []any{
				map[string]any{"key": "audit_enabled", "op": "eq", "value": "true"},
				map[string]any{"key": "im_remote_enabled", "op": "eq", "value": "false"},
			},
			"config_action": "downgrade"}); code != 200 {
		t.Fatalf("create baseline policy: got %d", code)
	}
	// Audit off drifts within one heartbeat: reason + failed key +
	// disposition in force, all in the same response.
	code, out := hb(tok, map[string]any{"audit_enabled": "false", "im_remote_enabled": "false"})
	if code != 200 {
		t.Fatalf("heartbeat audit off: got %d %v", code, out)
	}
	reasons, _ := out["drift_reasons"].([]any)
	if !hasCode(reasons, "config_assertion_failed") {
		t.Fatalf("audit off drift = %v, want config_assertion_failed", reasons)
	}
	if !hasCode(out["config_drift"].([]any), "audit_enabled") {
		t.Fatalf("audit off config_drift = %v, want [audit_enabled]", out["config_drift"])
	}
	if out["config_action"] != "downgrade" {
		t.Fatalf("audit off config_action = %v, want downgrade", out["config_action"])
	}
	if m := term(); !hasCode(fieldList(m, "config_drift"), "audit_enabled") {
		t.Fatalf("terminal record config = %v, want drift [audit_enabled]", m["config_drift"])
	} else if act, _ := m["config_action"].(string); act != "downgrade" {
		t.Fatalf("terminal record config_action = %q, want downgrade", act)
	}
	// Fixing the config clears drift and disposition on the next
	// heartbeat (auto-remediation, no admin click).
	code, out = hb(tok, map[string]any{"audit_enabled": "true", "im_remote_enabled": "false"})
	if code != 200 {
		t.Fatalf("heartbeat fixed: got %d %v", code, out)
	}
	if len(out["drift_reasons"].([]any)) != 0 || out["config_action"] != "" {
		t.Fatalf("fixed heartbeat = %v, want clean", out)
	}
	if m := term(); len(fieldList(m, "config_drift")) != 0 {
		t.Fatalf("terminal after fix = %v, want clean", m)
	} else if act, _ := m["config_action"].(string); act != "" {
		t.Fatalf("terminal after fix config_action = %q, want empty", act)
	}
	// An old heartbeat with no config: unverified keys, no drift,
	// no disposition — flagged, not failed.
	code, out = hb(tok, nil)
	if code != 200 {
		t.Fatalf("heartbeat no config: got %d %v", code, out)
	}
	if len(out["drift_reasons"].([]any)) != 0 || out["config_action"] != "" {
		t.Fatalf("no-config heartbeat = %v, want no drift and no action", out)
	}
	unv, _ := out["config_unverified"].([]any)
	if len(unv) != 2 || !hasCode(unv, "audit_enabled") || !hasCode(unv, "im_remote_enabled") {
		t.Fatalf("no-config config_unverified = %v, want both keys", unv)
	}
	if m := term(); len(fieldList(m, "config_unverified")) != 2 {
		t.Fatalf("terminal config_unverified = %v, want 2 keys", m["config_unverified"])
	}
	// Observe disposition still drifts (visible + alerted) but
	// records the lighter rung on the terminal.
	if code, _ := call("POST", "/api/attestation/policies", adminSess,
		map[string]any{"agent_type": "codex",
			"config_assertions": []any{
				map[string]any{"key": "audit_enabled", "op": "eq", "value": "true"},
			},
			"config_action": "observe"}); code != 200 {
		t.Fatalf("create observe policy: got %d", code)
	}
	code, out = hb(tok, map[string]any{"audit_enabled": "false"})
	if code != 200 {
		t.Fatalf("heartbeat observe: got %d %v", code, out)
	}
	reasons, _ = out["drift_reasons"].([]any)
	if !hasCode(reasons, "config_assertion_failed") || out["config_action"] != "observe" {
		t.Fatalf("observe heartbeat = %v, want drift + observe action", out)
	}
	if code, _ := call("DELETE", "/api/attestation/policies/codex", adminSess, nil); code != 200 {
		t.Fatalf("delete baseline policy: got %d", code)
	}
}

// F45 slice 2: heartbeat connection summaries are judged
// server-side against the effective allowlist; off-list hosts
// drift with the same reason code as the model endpoint, the
// judged summary is stored on the terminal record, and the
// egress alert fires once per newly seen host (not once per
// heartbeat) and clears when the summary comes back clean.
func TestTerminalHeartbeatEgressConnections(t *testing.T) {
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
	hb := func(tok string, extra map[string]any) (int, map[string]any) {
		body := map[string]any{"version": "1.0.0", "config_hash": "abababababababababababababababababababababababababababababababab",
			"plugins": []string{}, "guard_applied": true, "os": "linux"}
		for k, v := range extra {
			body[k] = v
		}
		return call("POST", "/api/terminals/heartbeat", tok, body)
	}
	terminalEvents := func(action string) []map[string]any {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+"/api/audit/export?kind=terminal", nil)
		req.Header.Set("Authorization", "Bearer "+adminSess)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		var out []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if line == "" {
				continue
			}
			var ev map[string]any
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("export line is not JSON: %q", line)
			}
			if ev["action"] == action {
				out = append(out, ev)
			}
		}
		return out
	}
	hasReason := func(out map[string]any, code string) bool {
		reasons, _ := out["drift_reasons"].([]any)
		for _, r := range reasons {
			if r == code {
				return true
			}
		}
		return false
	}
	strs := func(v any) []string {
		list, _ := v.([]any)
		out := make([]string, 0, len(list))
		for _, e := range list {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}

	// Allowlist: one domain, one BYOA CIDR, one managed-only CIDR.
	if code, _ := call("PUT", "/api/egress", adminSess, map[string]any{"entries": []any{
		map[string]any{"kind": "domain", "value": "api.example.com"},
		map[string]any{"kind": "cidr", "value": "10.20.0.0/16", "tier": "byoa"},
		map[string]any{"kind": "cidr", "value": "10.30.0.0/16", "tier": "managed"},
	}}); code != 200 {
		t.Fatalf("PUT /api/egress: got %d", code)
	}
	tok := mintToken("codex", "byoa")
	conns := []any{
		map[string]any{"endpoint": "api.example.com", "process": "codex", "hits": 2, "source": "guard"},
		map[string]any{"endpoint": "rogue.example", "process": "codex", "hits": 1, "source": "guard"},
		map[string]any{"endpoint": "203.0.113.9", "process": "codex", "hits": 1, "source": "os"},
		map[string]any{"endpoint": "10.20.3.4", "process": "codex", "hits": 1, "source": "os"},
		map[string]any{"endpoint": "10.30.1.1", "process": "codex", "hits": 1, "source": "os"},
		map[string]any{"endpoint": "127.0.0.1", "hits": 3, "source": "os"},
	}
	code, out := hb(tok, map[string]any{"egress_connections": conns})
	if code != 200 {
		t.Fatalf("heartbeat with connections: got %d %v", code, out)
	}
	if !hasReason(out, "egress_endpoint_not_allowlisted") {
		t.Fatalf("off-list connections must drift, got %v", out["drift_reasons"])
	}
	wantDrift := []string{"10.30.1.1", "203.0.113.9", "rogue.example"}
	if got := strs(out["egress_conn_drift"]); fmt.Sprint(got) != fmt.Sprint(wantDrift) {
		t.Fatalf("egress_conn_drift = %v, want %v", got, wantDrift)
	}
	// The first drift is covered by terminal_drift (which
	// carries the connections in its detail); the dedicated
	// egress event must not double-fire on the same heartbeat.
	if evs := terminalEvents("terminal_drift"); len(evs) != 1 {
		t.Fatalf("terminal_drift events = %d, want 1", len(evs))
	} else if det, _ := evs[0]["detail"].(map[string]any); det["egress_connections"] != "10.30.1.1,203.0.113.9,rogue.example" {
		t.Fatalf("terminal_drift detail must name the connections, got %v", det)
	}
	if evs := terminalEvents("terminal_egress_drift"); len(evs) != 0 {
		t.Fatalf("terminal_egress_drift must not double-fire with terminal_drift, got %d", len(evs))
	}
	// The stored summary carries the server's verdict per entry.
	code, list := call("GET", "/api/terminals", adminSess, nil)
	if code != 200 {
		t.Fatalf("list terminals: got %d", code)
	}
	terms, _ := list["terminals"].([]any)
	if len(terms) != 1 {
		t.Fatalf("terminals = %d, want 1", len(terms))
	}
	rec, _ := terms[0].(map[string]any)
	stored, _ := rec["egress_connections"].([]any)
	if len(stored) != 6 {
		t.Fatalf("stored connections = %d, want 6", len(stored))
	}
	wantAllowed := map[string]bool{"api.example.com": true, "rogue.example": false,
		"203.0.113.9": false, "10.20.3.4": true, "10.30.1.1": false, "127.0.0.1": true}
	for _, e := range stored {
		m, _ := e.(map[string]any)
		ep, _ := m["endpoint"].(string)
		if m["allowed"] != wantAllowed[ep] {
			t.Fatalf("stored %s allowed=%v, want %v", ep, m["allowed"], wantAllowed[ep])
		}
	}
	// A second heartbeat with one new off-list host fires the
	// dedicated egress event exactly once, naming only the new
	// host; repeating it fires nothing more.
	conns2 := append(append([]any{}, conns...),
		map[string]any{"endpoint": "evil.example", "process": "codex", "hits": 1, "source": "guard"})
	if code, out := hb(tok, map[string]any{"egress_connections": conns2}); code != 200 || !hasReason(out, "egress_endpoint_not_allowlisted") {
		t.Fatalf("second heartbeat: got %d %v", code, out)
	}
	if evs := terminalEvents("terminal_egress_drift"); len(evs) != 1 {
		t.Fatalf("terminal_egress_drift events = %d, want 1", len(evs))
	} else if det, _ := evs[0]["detail"].(map[string]any); det["connections"] != "evil.example" {
		t.Fatalf("egress event must name only the new host, got %v", det)
	}
	if code, _ := hb(tok, map[string]any{"egress_connections": conns2}); code != 200 {
		t.Fatalf("repeat heartbeat: got %d", code)
	}
	if evs := terminalEvents("terminal_egress_drift"); len(evs) != 1 {
		t.Fatalf("repeat heartbeat must not re-fire, got %d events", len(evs))
	}
	// A clean heartbeat clears the drift and records remediation.
	code, out = hb(tok, map[string]any{"egress_connections": []any{}})
	if code != 200 {
		t.Fatalf("clean heartbeat: got %d %v", code, out)
	}
	if reasons, _ := out["drift_reasons"].([]any); len(reasons) != 0 {
		t.Fatalf("clean heartbeat must clear drift, got %v", reasons)
	}
	if got := strs(out["egress_conn_drift"]); len(got) != 0 {
		t.Fatalf("clean heartbeat must clear conn drift, got %v", got)
	}
	if evs := terminalEvents("terminal_egress_remediated"); len(evs) != 1 {
		t.Fatalf("terminal_egress_remediated events = %d, want 1", len(evs))
	} else if det, _ := evs[0]["detail"].(map[string]any); det["previous_connections"] == nil || !strings.Contains(det["previous_connections"].(string), "rogue.example") {
		t.Fatalf("remediation must name the previous connections, got %v", det)
	}
	// Validation: over-cap and bad source are rejected.
	many := make([]any, 0, 65)
	for i := 0; i < 65; i++ {
		many = append(many, map[string]any{"endpoint": "x.example", "source": "guard"})
	}
	if code, _ := hb(tok, map[string]any{"egress_connections": many}); code != 400 {
		t.Fatalf("over-cap connections: want 400, got %d", code)
	}
	if code, _ := hb(tok, map[string]any{"egress_connections": []any{
		map[string]any{"endpoint": "x.example", "source": "sidecar"}}}); code != 400 {
		t.Fatalf("bad connection source: want 400, got %d", code)
	}
}

// TestTerminalHeartbeatEgressAction covers the F45 slice 3 ladder:
// either egress signal drifting takes the policy's disposition
// (default downgrade), an admin changing the policy re-grades a
// still-drifting terminal on its next heartbeat, and a clean
// heartbeat clears the disposition with the remediation event
// naming the previous action. A disabled policy clears it too.
func TestTerminalHeartbeatEgressAction(t *testing.T) {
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
	hb := func(tok string, extra map[string]any) (int, map[string]any) {
		body := map[string]any{"version": "1.0.0", "config_hash": "abababababababababababababababababababababababababababababababab",
			"plugins": []string{}, "guard_applied": true, "os": "linux"}
		for k, v := range extra {
			body[k] = v
		}
		return call("POST", "/api/terminals/heartbeat", tok, body)
	}
	terminalEvents := func(action string) []map[string]any {
		t.Helper()
		req, _ := http.NewRequest("GET", srv.URL+"/api/audit/export?kind=terminal", nil)
		req.Header.Set("Authorization", "Bearer "+adminSess)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		var out []map[string]any
		for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
			if line == "" {
				continue
			}
			var ev map[string]any
			if err := json.Unmarshal([]byte(line), &ev); err != nil {
				t.Fatalf("export line is not JSON: %q", line)
			}
			if ev["action"] == action {
				out = append(out, ev)
			}
		}
		return out
	}
	actionOf := func(out map[string]any) string {
		s, _ := out["egress_action"].(string)
		return s
	}

	// Allowlist: one domain. The default disposition is
	// downgrade (the F40 config_action default).
	if code, _ := call("PUT", "/api/egress", adminSess, map[string]any{"entries": []any{
		map[string]any{"kind": "domain", "value": "api.example.com"},
	}}); code != 200 {
		t.Fatalf("PUT /api/egress: got %d", code)
	}
	tok := mintToken("codex", "managed")
	offList := map[string]any{
		"config": map[string]any{"model_endpoint": "https://rogue.example/v1"}}
	listed := map[string]any{
		"config": map[string]any{"model_endpoint": "https://api.example.com/v1"}}

	// Off-list endpoint drifts and takes the default downgrade.
	code, out := hb(tok, offList)
	if code != 200 {
		t.Fatalf("heartbeat: got %d %v", code, out)
	}
	if got := actionOf(out); got != "downgrade" {
		t.Fatalf("egress_action = %q, want downgrade", got)
	}
	if evs := terminalEvents("terminal_egress_action"); len(evs) != 1 {
		t.Fatalf("terminal_egress_action events = %d, want 1", len(evs))
	} else if det, _ := evs[0]["detail"].(map[string]any); det["action"] != "downgrade" || det["endpoint"] != "rogue.example" {
		t.Fatalf("action event detail = %v, want downgrade + rogue.example", det)
	}

	// Re-grading: the admin switches the policy to observe and
	// the still-drifting terminal follows on its next heartbeat.
	if code, _ := call("PUT", "/api/egress", adminSess, map[string]any{"action": "observe"}); code != 200 {
		t.Fatalf("PUT action observe: got %d", code)
	}
	if code, out := hb(tok, offList); code != 200 {
		t.Fatalf("heartbeat: got %d %v", code, out)
	} else if got := actionOf(out); got != "observe" {
		t.Fatalf("egress_action = %q, want observe", got)
	}
	if evs := terminalEvents("terminal_egress_action"); len(evs) != 2 {
		t.Fatalf("terminal_egress_action events = %d, want 2", len(evs))
	} else if det, _ := evs[1]["detail"].(map[string]any); det["action"] != "observe" {
		t.Fatalf("second action event detail = %v, want observe", det)
	}

	// block_sensitive takes over the same way.
	if code, _ := call("PUT", "/api/egress", adminSess, map[string]any{"action": "block_sensitive"}); code != 200 {
		t.Fatalf("PUT action block_sensitive: got %d", code)
	}
	if code, out := hb(tok, offList); code != 200 {
		t.Fatalf("heartbeat: got %d %v", code, out)
	} else if got := actionOf(out); got != "block_sensitive" {
		t.Fatalf("egress_action = %q, want block_sensitive", got)
	}

	// A connection-summary drift holds the same disposition even
	// once the model endpoint is back on the list.
	code, out = hb(tok, map[string]any{
		"config": map[string]any{"model_endpoint": "https://api.example.com/v1"},
		"egress_connections": []any{
			map[string]any{"endpoint": "rogue-conn.example", "process": "codex", "hits": 1, "source": "guard"},
		}})
	if code != 200 {
		t.Fatalf("heartbeat: got %d %v", code, out)
	}
	if got := actionOf(out); got != "block_sensitive" {
		t.Fatalf("connection drift egress_action = %q, want block_sensitive", got)
	}

	// A clean heartbeat clears the disposition; the remediation
	// event names the previous action.
	code, out = hb(tok, listed)
	if code != 200 {
		t.Fatalf("clean heartbeat: got %d %v", code, out)
	}
	if got := actionOf(out); got != "" {
		t.Fatalf("clean heartbeat egress_action = %q, want empty", got)
	}
	if evs := terminalEvents("terminal_egress_remediated"); len(evs) != 1 {
		t.Fatalf("terminal_egress_remediated events = %d, want 1", len(evs))
	} else if det, _ := evs[0]["detail"].(map[string]any); det["previous_action"] != "block_sensitive" {
		t.Fatalf("remediation detail = %v, want previous_action block_sensitive", det)
	}
	if evs := terminalEvents("terminal_egress_action"); len(evs) != 4 {
		t.Fatalf("terminal_egress_action events = %d, want 4 (no repeat on clean)", len(evs))
	}

	// Disabled policy: the feature is off, nothing drifts and no
	// disposition is set.
	if code, _ := call("PUT", "/api/egress", adminSess, map[string]any{"enabled": false}); code != 200 {
		t.Fatalf("disable policy: got %d", code)
	}
	code, out = hb(tok, offList)
	if code != 200 {
		t.Fatalf("disabled heartbeat: got %d %v", code, out)
	}
	if reasons, _ := out["drift_reasons"].([]any); len(reasons) != 0 {
		t.Fatalf("disabled policy must not drift, got %v", reasons)
	}
	if got := actionOf(out); got != "" {
		t.Fatalf("disabled policy egress_action = %q, want empty", got)
	}
	if code, _ := call("PUT", "/api/egress", adminSess, map[string]any{"enabled": true, "action": "downgrade"}); code != 200 {
		t.Fatalf("re-enable policy: got %d", code)
	}
}
