package api_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
)

func TestEgressPolicyAPI(t *testing.T) {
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
	findEntry := func(list []any, value, source string) map[string]any {
		for _, e := range list {
			m, _ := e.(map[string]any)
			if m["value"] == value && m["source"] == source {
				return m
			}
		}
		return nil
	}

	// Default policy: enabled, no manual entries; the effective
	// list still carries the seeded channels' hosts.
	code, v := call("GET", "/api/egress", adminSess, nil)
	if code != 200 {
		t.Fatalf("GET /api/egress: got %d %v", code, v)
	}
	if v["enabled"] != true {
		t.Fatalf("default policy must be enabled, got %v", v)
	}
	eff, _ := v["effective"].([]any)
	if findEntry(eff, "127.0.0.1", "channel") == nil {
		t.Fatalf("effective list must carry the seeded channel host, got %v", eff)
	}

	// Employees may not read or write the policy.
	if code, _ := call("GET", "/api/egress", empSess, nil); code != 403 {
		t.Fatalf("employee GET: got %d, want 403", code)
	}
	if code, _ := call("PUT", "/api/egress", empSess, map[string]any{"enabled": false}); code != 403 {
		t.Fatalf("employee PUT: got %d, want 403", code)
	}

	// A channel's host joins the effective list automatically
	// (F45 item 4: one endpoint registry, not two).
	if code, _ := call("POST", "/api/channels", adminSess, map[string]any{
		"name": "egress-demo", "base_url": "https://llm.example.invalid/v1",
		"models": []string{"mock-eco"}}); code != 201 {
		t.Fatalf("create channel: got %d", code)
	}
	code, v = call("GET", "/api/egress", adminSess, nil)
	if code != 200 {
		t.Fatalf("GET after channel: got %d", code)
	}
	eff, _ = v["effective"].([]any)
	if findEntry(eff, "llm.example.invalid", "channel") == nil {
		t.Fatalf("channel host must join the effective list, got %v", eff)
	}

	// Manual entries: a domain, a CIDR and a tier-scoped domain.
	code, v = call("PUT", "/api/egress", adminSess, map[string]any{
		"entries": []map[string]any{
			{"kind": "domain", "value": "gw.corp.example", "note": "gateway"},
			{"kind": "cidr", "value": "10.20.0.0/16"},
			{"kind": "domain", "value": "mgmt.corp.example", "tier": "managed"},
		}})
	if code != 200 {
		t.Fatalf("PUT entries: got %d %v", code, v)
	}
	entries, _ := v["entries"].([]any)
	if len(entries) != 3 {
		t.Fatalf("stored entries = %d, want 3", len(entries))
	}
	eff, _ = v["effective"].([]any)
	if findEntry(eff, "gw.corp.example", "manual") == nil || findEntry(eff, "llm.example.invalid", "channel") == nil {
		t.Fatalf("effective list must hold manual + channel entries, got %v", eff)
	}

	// Validation: bad CIDR, bad domain, duplicate, channel source.
	for _, bad := range []any{
		map[string]any{"entries": []map[string]any{{"kind": "cidr", "value": "10.0.0.0/33"}}},
		map[string]any{"entries": []map[string]any{{"kind": "domain", "value": "not a host!!!"}}},
		map[string]any{"entries": []map[string]any{
			{"kind": "domain", "value": "gw.corp.example"},
			{"kind": "domain", "value": "GW.CORP.EXAMPLE"},
		}},
		map[string]any{"entries": []map[string]any{{"kind": "domain", "value": "x.example.com", "source": "channel"}}},
	} {
		if code, _ := call("PUT", "/api/egress", adminSess, bad); code != 400 {
			t.Fatalf("PUT %v: got %d, want 400", bad, code)
		}
	}
	// A rejected PUT leaves the stored policy untouched.
	code, v = call("GET", "/api/egress", adminSess, nil)
	entries, _ = v["entries"].([]any)
	if len(entries) != 3 {
		t.Fatalf("rejected PUT must not change entries, got %d", len(entries))
	}

	// F45 slice 3: the drift disposition. The default is
	// downgrade (the F40 config_action default); an admin can
	// pick any rung, and an unknown rung is rejected without
	// touching the stored policy.
	code, v = call("GET", "/api/egress", adminSess, nil)
	if v["action"] != "downgrade" {
		t.Fatalf("default action = %v, want downgrade", v["action"])
	}
	code, v = call("PUT", "/api/egress", adminSess, map[string]any{"action": "block_sensitive"})
	if code != 200 || v["action"] != "block_sensitive" {
		t.Fatalf("PUT action block_sensitive: got %d %v", code, v)
	}
	if code, _ := call("PUT", "/api/egress", adminSess, map[string]any{"action": "ban"}); code != 400 {
		t.Fatalf("PUT unknown action: got %d, want 400", code)
	}
	code, v = call("GET", "/api/egress", adminSess, nil)
	if v["action"] != "block_sensitive" {
		t.Fatalf("rejected PUT must not change action, got %v", v["action"])
	}
	// Partial update: changing the entries keeps the action.
	code, v = call("PUT", "/api/egress", adminSess, map[string]any{
		"entries": []map[string]any{{"kind": "domain", "value": "gw.corp.example"}}})
	if code != 200 || v["action"] != "block_sensitive" {
		t.Fatalf("PUT entries must keep action: got %d %v", code, v)
	}

	// The update is audited (counts only — no endpoint values in
	// the detail beyond what the policy itself holds).
	code, aud := call("GET", "/api/audit?kind=egress", adminSess, nil)
	if code != 200 {
		t.Fatalf("audit query: got %d", code)
	}
	events, _ := aud["events"].([]any)
	found := false
	for _, e := range events {
		m, _ := e.(map[string]any)
		if m["action"] == "egress_policy_updated" {
			found = true
		}
	}
	if !found {
		t.Fatalf("egress_policy_updated audit event missing, got %v", events)
	}

	// Reset to the default so later tests start clean.
	if code, _ := call("PUT", "/api/egress", adminSess,
		map[string]any{"enabled": true, "entries": []any{}, "action": "downgrade"}); code != 200 {
		t.Fatalf("reset policy: got %d", code)
	}
}

func TestTerminalHeartbeatEgressDrift(t *testing.T) {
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
		if s, _ := call("POST", "/api/device/approve", empSess, map[string]any{"code": code, "device_name": "test-egress"}); s != 200 {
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
		body := map[string]any{"version": "1.0.0",
			"config_hash": "abababababababababababababababababababababababababababababababab",
			"plugins":     []string{}, "guard_applied": true, "os": "linux"}
		for k, v := range extra {
			body[k] = v
		}
		return call("POST", "/api/terminals/heartbeat", tok, body)
	}
	egressDriftOf := func(agent string) string {
		t.Helper()
		code, out := call("GET", "/api/terminals?agent_type="+agent, adminSess, nil)
		if code != 200 {
			t.Fatalf("list terminals: got %d", code)
		}
		list, _ := out["terminals"].([]any)
		for _, item := range list {
			m, _ := item.(map[string]any)
			if s, _ := m["egress_drift"].(string); s != "" {
				return s
			}
		}
		return ""
	}
	auditHas := func(action string) bool {
		t.Helper()
		code, out := call("GET", "/api/audit?kind=terminal", adminSess, nil)
		if code != 200 {
			t.Fatalf("audit query: got %d", code)
		}
		events, _ := out["events"].([]any)
		for _, e := range events {
			m, _ := e.(map[string]any)
			if m["action"] == action {
				return true
			}
		}
		return false
	}
	auditDetail := func(action, key string) string {
		t.Helper()
		code, out := call("GET", "/api/audit?kind=terminal", adminSess, nil)
		if code != 200 {
			t.Fatalf("audit query: got %d", code)
		}
		events, _ := out["events"].([]any)
		for _, e := range events {
			m, _ := e.(map[string]any)
			if m["action"] == action {
				if d, _ := m["detail"].(map[string]any); d != nil {
					s, _ := d[key].(string)
					return s
				}
			}
		}
		return ""
	}

	// A channel host is allowlisted through the registry (F45
	// item 4), so the fix case below uses it.
	if code, _ := call("POST", "/api/channels", adminSess, map[string]any{
		"name": "egress-fix", "base_url": "https://llm.example.invalid/v1",
		"models": []string{"mock-eco"}}); code != 201 {
		t.Fatalf("create channel: got %d", code)
	}
	tok := mintToken("codex", "managed")

	// Off-list endpoint: drifts within one heartbeat, host stored
	// on the record. The first drift is carried (and alerted) by
	// terminal_drift itself, whose detail names the endpoint.
	code, out := hb(tok, map[string]any{
		"config": map[string]any{"model_endpoint": "https://api.openai.com/v1"}})
	if code != 200 {
		t.Fatalf("heartbeat: got %d %v", code, out)
	}
	reasons, _ := out["drift_reasons"].([]any)
	found := false
	for _, r := range reasons {
		if r == "egress_endpoint_not_allowlisted" {
			found = true
		}
	}
	if !found {
		t.Fatalf("off-list endpoint must drift, got %v", reasons)
	}
	if got := egressDriftOf("codex"); got != "api.openai.com" {
		t.Fatalf("egress_drift = %q, want api.openai.com", got)
	}
	if got := auditDetail("terminal_drift", "egress_endpoint"); got != "api.openai.com" {
		t.Fatalf("terminal_drift detail egress_endpoint = %q, want api.openai.com", got)
	}

	// A channel-derived host clears it; the remediation is audited.
	code, out = hb(tok, map[string]any{
		"config": map[string]any{"model_endpoint": "https://llm.example.invalid/v1"}})
	if code != 200 {
		t.Fatalf("heartbeat fix: got %d %v", code, out)
	}
	if reasons, _ := out["drift_reasons"].([]any); len(reasons) != 0 {
		t.Fatalf("allowlisted endpoint must clear drift, got %v", reasons)
	}
	if got := egressDriftOf("codex"); got != "" {
		t.Fatalf("egress_drift must clear, got %q", got)
	}
	if !auditHas("terminal_egress_remediated") {
		t.Fatalf("terminal_egress_remediated audit event missing")
	}

	// Loopback is the managed path: never drifts.
	if code, out := hb(tok, map[string]any{
		"config": map[string]any{"model_endpoint": "http://127.0.0.1:8899"}}); code != 200 {
		t.Fatalf("loopback heartbeat: got %d %v", code, out)
	} else if reasons, _ := out["drift_reasons"].([]any); len(reasons) != 0 {
		t.Fatalf("loopback endpoint must not drift, got %v", reasons)
	}

	// The sidecar's own self-report is the second signal: with no
	// model_endpoint, a violation report still drifts.
	code, out = hb(tok, map[string]any{
		"egress": map[string]any{"allowed": false, "host": "api.openai.com"}})
	if code != 200 {
		t.Fatalf("self-report heartbeat: got %d %v", code, out)
	}
	if reasons, _ := out["drift_reasons"].([]any); !containsStringAny(reasons, "egress_endpoint_not_allowlisted") {
		t.Fatalf("self-reported violation must drift, got %v", reasons)
	}

	// Old sidecars report neither: no judgment, never failed.
	code, out = hb(tok, nil)
	if code != 200 {
		t.Fatalf("old heartbeat: got %d %v", code, out)
	}
	if reasons, _ := out["drift_reasons"].([]any); len(reasons) != 0 {
		t.Fatalf("heartbeat without egress evidence must not drift, got %v", reasons)
	}

	// Disabled policy: the feature is off, nothing drifts.
	if code, _ := call("PUT", "/api/egress", adminSess, map[string]any{"enabled": false}); code != 200 {
		t.Fatalf("disable policy: got %d", code)
	}
	code, out = hb(tok, map[string]any{
		"config": map[string]any{"model_endpoint": "https://api.openai.com/v1"}})
	if code != 200 {
		t.Fatalf("disabled heartbeat: got %d %v", code, out)
	}
	if reasons, _ := out["drift_reasons"].([]any); len(reasons) != 0 {
		t.Fatalf("disabled policy must not drift, got %v", reasons)
	}
	if code, _ := call("PUT", "/api/egress", adminSess, map[string]any{"enabled": true}); code != 200 {
		t.Fatalf("re-enable policy: got %d", code)
	}

	// The dedicated terminal_egress_drift event fires when the
	// terminal is ALREADY drifted for another reason: terminal_drift
	// does not fire again, so this event is the only record (and
	// alert) of the new violation. A version policy drifts this
	// terminal first; the off-list endpoint then adds the egress
	// reason without a fresh terminal_drift.
	if code, _ := call("POST", "/api/attestation/policies", adminSess,
		map[string]any{"agent_type": "codex", "min_version": "9.9.9"}); code != 200 {
		t.Fatalf("create version policy: got %d", code)
	}
	code, out = hb(tok, map[string]any{
		"config": map[string]any{"model_endpoint": "https://llm.example.invalid/v1"}})
	if code != 200 {
		t.Fatalf("version drift heartbeat: got %d %v", code, out)
	}
	if reasons, _ := out["drift_reasons"].([]any); !containsStringAny(reasons, "version_below_minimum") {
		t.Fatalf("version policy must drift first, got %v", reasons)
	}
	code, out = hb(tok, map[string]any{
		"config": map[string]any{"model_endpoint": "https://api.openai.com/v1"}})
	if code != 200 {
		t.Fatalf("egress drift on drifted terminal: got %d %v", code, out)
	}
	if reasons, _ := out["drift_reasons"].([]any); !containsStringAny(reasons, "egress_endpoint_not_allowlisted") {
		t.Fatalf("egress reason must join existing drift, got %v", reasons)
	}
	if !auditHas("terminal_egress_drift") {
		t.Fatalf("terminal_egress_drift audit event missing on already-drifted terminal")
	}
	if code, _ := call("DELETE", "/api/attestation/policies/codex", adminSess, nil); code != 200 {
		t.Fatalf("delete version policy: got %d", code)
	}
}

func containsStringAny(list []any, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
