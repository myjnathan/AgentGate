package sidecar_test

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/myjnathan/agentgate/internal/sidecar"
)

// F41 slice 2: the employee confirmation channel — the loopback
// /confirmations page lists this token's pending calls and proxies
// decisions to the gateway's /mine endpoints with the agent token.

func getPage(t *testing.T, base, path string) (int, string) {
	t.Helper()
	resp, err := http.Get(base + path)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func postDecision(t *testing.T, base, path string) (int, string) {
	t.Helper()
	// Do not follow the 303 back to the list: the redirect itself
	// is the success signal.
	cli := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	resp, err := cli.Post(base+path, "application/x-www-form-urlencoded", strings.NewReader(""))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(body)
}

func TestConfirmationsPage(t *testing.T) {
	gw := &fakeGateway{mine: []map[string]any{
		{"id": "tc_1", "tool": "rest.fake_send", "actor": "chenjing", "risk": "external",
			"status": "pending", "expires_at": "2026-12-01T05:00:00Z"},
	}}
	_, s := startSidecarServer(t, gw, sidecar.Config{})

	// Before any agent request, the daemon has no token to ask with.
	code, body := getPage(t, s.URL, "/confirmations")
	if code != 200 {
		t.Fatalf("page without token: got %d, want 200", code)
	}
	if !strings.Contains(body, "尚未收到 Agent 令牌") {
		t.Fatalf("page without token must say so, got:\n%s", body)
	}

	// One proxied chat teaches the daemon the token.
	if code, _ := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 200 {
		t.Fatalf("seed chat: got %d", code)
	}
	code, body = getPage(t, s.URL, "/confirmations")
	if code != 200 {
		t.Fatalf("page: got %d, want 200", code)
	}
	for _, want := range []string{"rest.fake_send", "external", "chenjing",
		"/confirmations/tc_1/approve", "/confirmations/tc_1/deny"} {
		if !strings.Contains(body, want) {
			t.Fatalf("page must contain %q, got:\n%s", want, body)
		}
	}
	// The page shows no call arguments and no fingerprint.
	if strings.Contains(body, "args_fingerprint") || strings.Contains(body, "employee_id") {
		t.Fatalf("page must not carry arguments or fingerprints, got:\n%s", body)
	}

	// Approving proxies the decision with the agent token and
	// redirects back to the list.
	code, _ = postDecision(t, s.URL, "/confirmations/tc_1/approve")
	if code != http.StatusSeeOther {
		t.Fatalf("approve: got %d, want 303", code)
	}
	gw.mu.Lock()
	decisions := append([]string(nil), gw.mineDecisions...)
	auths := append([]string(nil), gw.mineAuth...)
	gw.mu.Unlock()
	if len(decisions) != 1 || decisions[0] != "approve:tc_1" {
		t.Fatalf("gateway decisions = %v, want [approve:tc_1]", decisions)
	}
	for _, a := range auths {
		if a != "Bearer tok" {
			t.Fatalf("mine auth = %q, want Bearer tok", a)
		}
	}
	code, _ = postDecision(t, s.URL, "/confirmations/tc_1/deny")
	if code != http.StatusSeeOther {
		t.Fatalf("deny: got %d, want 303", code)
	}
	gw.mu.Lock()
	decisions = append([]string(nil), gw.mineDecisions...)
	gw.mu.Unlock()
	if len(decisions) != 2 || decisions[1] != "deny:tc_1" {
		t.Fatalf("gateway decisions = %v, want [approve:tc_1 deny:tc_1]", decisions)
	}
}

func TestConfirmationsDecisionGatewayError(t *testing.T) {
	gw := &fakeGateway{mineFail: true, mine: []map[string]any{
		{"id": "tc_9", "tool": "rest.fake_send", "actor": "chenjing", "risk": "external",
			"status": "pending", "expires_at": "2026-12-01T05:00:00Z"},
	}}
	_, s := startSidecarServer(t, gw, sidecar.Config{})
	if code, _ := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 200 {
		t.Fatalf("seed chat: got %d", code)
	}
	// A gateway failure is an error page, never a silent redirect.
	code, body := postDecision(t, s.URL, "/confirmations/tc_9/approve")
	if code != http.StatusBadGateway {
		t.Fatalf("failing approve: got %d, want 502", code)
	}
	if !strings.Contains(body, "决定未提交") {
		t.Fatalf("error page must say the decision was not submitted, got:\n%s", body)
	}
}

func TestConfirmationsBackgroundPoll(t *testing.T) {
	gw := &fakeGateway{mine: []map[string]any{
		{"id": "tc_1", "tool": "rest.fake_send", "actor": "chenjing", "risk": "external",
			"status": "pending", "expires_at": "2026-12-01T05:00:00Z"},
	}}
	srv, s := startSidecarServer(t, gw, sidecar.Config{HeartbeatIntervalSecs: 1})
	srv.StartBackground()
	if code, _ := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 200 {
		t.Fatalf("seed chat: got %d", code)
	}
	waitFor(t, "background poll reports 1 pending", func() bool {
		return sidecarStatus(t, s.URL).PendingConfirmations == 1
	})
	gw.mu.Lock()
	auths := append([]string(nil), gw.mineAuth...)
	gw.mu.Unlock()
	if len(auths) == 0 || auths[len(auths)-1] != "Bearer tok" {
		t.Fatalf("mine poll auth = %v, want Bearer tok", auths)
	}
	// The record is decided elsewhere: the next poll drops the
	// count and forgets the id (no second log line on reappear).
	gw.mu.Lock()
	gw.mine = nil
	gw.mu.Unlock()
	waitFor(t, "background poll reports 0 pending", func() bool {
		return sidecarStatus(t, s.URL).PendingConfirmations == 0
	})
}
