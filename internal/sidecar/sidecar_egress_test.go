package sidecar_test

import (
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/myjnathan/agentgate/internal/egress"
	"github.com/myjnathan/agentgate/internal/sidecar"
	"github.com/myjnathan/agentgate/internal/terminal"
)

// Terminal egress allowlist (backlog F45, slice 1): the sidecar
// self-checks its configured gateway URL against the snapshot list
// and refuses to forward when it is off-list; the refusal is
// counted on /status and reported through the heartbeat.
//
// Note: this sandbox intercepts traffic to the VM's non-loopback
// interface IP, so a reachable non-loopback gateway URL cannot be
// staged here. The refusal tests therefore inject the snapshot
// from the policy cache and point the gateway at an unreachable
// host — the refusal happens before any dial, so reachability is
// irrelevant to it. The allow + refresh + heartbeat-report paths
// run against the loopback fake gateway, which the allowlist
// always permits (the managed local path).

// cacheSnapshot writes a policy snapshot with the given egress
// list to a cache file and returns its path.
func cacheSnapshot(t *testing.T, entries []egress.Entry, enabled bool) string {
	t.Helper()
	cache := filepath.Join(t.TempDir(), "policy-cache.json")
	snap := terminal.NewPolicySnapshot(nil, nil, false, "internal").
		WithEgress(entries, enabled)
	b, _ := json.Marshal(snap)
	if err := os.WriteFile(cache, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return cache
}

func TestEgressRefusesOffListGateway(t *testing.T) {
	// The gateway URL is off-list and unreachable — unreachable
	// is fine, because the refusal happens before any dial.
	cache := cacheSnapshot(t, []egress.Entry{{Kind: "domain", Value: "api.example.com"}}, true)
	srv, err := sidecar.New(sidecar.Config{
		GatewayURL: "http://api.openai.com", PolicyCachePath: cache,
		HeartbeatIntervalSecs: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.StartBackground()
	s := httptest.NewServer(srv.Handler())
	t.Cleanup(s.Close)

	st := sidecarStatus(t, s.URL)
	if st.PolicySource != "cached" || !st.EgressChecked || st.EgressOK || st.EgressHost != "api.openai.com" {
		t.Fatalf("status = %+v, want cached + checked + not-ok + host api.openai.com", st)
	}
	if code, body := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 403 || !strings.Contains(body, "egress_not_allowlisted") {
		t.Fatalf("off-list gateway must refuse with 403 egress_not_allowlisted, got %d %s", code, body)
	}
	if code, body := postChat(t, s.URL, "tok", "mock-eco", "hello again"); code != 403 {
		t.Fatalf("second refusal must also be 403, got %d %s", code, body)
	}
	if got := sidecarStatus(t, s.URL).Counters.EgressBlocked; got != 2 {
		t.Fatalf("egress_blocked = %d, want 2", got)
	}
}

func TestEgressAllowsListedGateway(t *testing.T) {
	// The fake gateway serves a snapshot whose list holds a
	// domain entry; the gateway itself is loopback, so the managed
	// path is allowed and the chat must flow through.
	gw := &fakeGateway{
		policyEgress:        []egress.Entry{{Kind: "domain", Value: "api.example.com"}},
		policyEgressEnabled: true,
	}
	srv, s := startSidecarServer(t, gw, sidecar.Config{HeartbeatIntervalSecs: 1})
	srv.StartBackground()

	// The seed chat triggers the refresh; by the time the check is
	// on, the next chat must reach the gateway.
	if code, _ := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 200 {
		t.Fatalf("seed chat: got %d", code)
	}
	waitFor(t, "egress check", func() bool {
		st := sidecarStatus(t, s.URL)
		return st.EgressChecked && st.EgressOK
	})
	if code, _ := postChat(t, s.URL, "tok", "mock-eco", "hello again"); code != 200 {
		t.Fatalf("listed gateway must forward, got %d", code)
	}
	if got := gw.calls(); got != 2 {
		t.Fatalf("gateway must receive both chats, got %d calls", got)
	}
	if got := sidecarStatus(t, s.URL).Counters.EgressBlocked; got != 0 {
		t.Fatalf("egress_blocked = %d, want 0", got)
	}

	// The heartbeat reports the check (allowed, loopback host) so
	// the server sees the endpoint is judged, not just unreported.
	waitFor(t, "egress heartbeat", func() bool {
		if gw.heartbeatCount() == 0 {
			return false
		}
		var body struct {
			Egress *terminal.EgressReport `json:"egress"`
		}
		if json.Unmarshal([]byte(gw.lastHeartbeat()), &body) != nil || body.Egress == nil {
			return false
		}
		return body.Egress.Allowed && body.Egress.Host == "127.0.0.1"
	})
}

func TestEgressNoListMeansNoEnforcement(t *testing.T) {
	// No egress list at all (old server): the check is off and
	// nothing is refused — the chat fails only because the gateway
	// itself is unreachable, not at the egress gate.
	srv, err := sidecar.New(sidecar.Config{
		GatewayURL: "http://127.0.0.1:1", HeartbeatIntervalSecs: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.StartBackground()
	s := httptest.NewServer(srv.Handler())
	t.Cleanup(s.Close)
	if code, body := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 502 || !strings.Contains(body, "upstream_unavailable") {
		t.Fatalf("without a list the chat must reach the dial step, got %d %s", code, body)
	}
	if got := sidecarStatus(t, s.URL).EgressChecked; got {
		t.Fatalf("without a list the check must be off, got checked=true")
	}
}

func TestEgressLoopbackAlwaysAllowed(t *testing.T) {
	// A snapshot whose list holds only api.example.com, served
	// from the cache: the gateway URL is loopback, so the managed
	// path is allowed even though the list does not name it.
	cache := cacheSnapshot(t, []egress.Entry{{Kind: "domain", Value: "api.example.com"}}, true)
	srv, err := sidecar.New(sidecar.Config{
		GatewayURL: "http://127.0.0.1:1", PolicyCachePath: cache,
		HeartbeatIntervalSecs: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	srv.StartBackground()
	s := httptest.NewServer(srv.Handler())
	t.Cleanup(s.Close)
	st := sidecarStatus(t, s.URL)
	if st.PolicySource != "cached" {
		t.Fatalf("want cached policy, got %+v", st)
	}
	if !st.EgressChecked || !st.EgressOK {
		t.Fatalf("loopback gateway must pass the check, got checked %v ok %v", st.EgressChecked, st.EgressOK)
	}
	if code, body := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 502 || !strings.Contains(body, "upstream_unavailable") {
		t.Fatalf("loopback chat must reach the dial step, got %d %s", code, body)
	}
	if got := sidecarStatus(t, s.URL).Counters.EgressBlocked; got != 0 {
		t.Fatalf("egress_blocked = %d, want 0", got)
	}
}

func TestEgressDisabledPolicyMeansNoEnforcement(t *testing.T) {
	// The snapshot says the feature is off: the check stays off
	// and chats flow to the gateway normally (no refusal, no
	// counter), even though the list would not have allowed the
	// endpoint had the feature been on.
	cache := cacheSnapshot(t, []egress.Entry{{Kind: "domain", Value: "api.example.com"}}, false)
	gw := &fakeGateway{}
	srv, s := startSidecarServer(t, gw, sidecar.Config{
		PolicyCachePath: cache, HeartbeatIntervalSecs: -1,
	})
	srv.StartBackground()
	st := sidecarStatus(t, s.URL)
	if st.PolicySource != "cached" || st.EgressChecked {
		t.Fatalf("disabled policy must leave the check off, got %+v", st)
	}
	if code, _ := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 200 {
		t.Fatalf("disabled policy must forward normally, got %d", code)
	}
	if got := sidecarStatus(t, s.URL).Counters.EgressBlocked; got != 0 {
		t.Fatalf("egress_blocked = %d, want 0", got)
	}
}

// F45 slice 2: the heartbeat carries the connection summary —
// the hosts this sidecar dialled (source "guard", exact
// hostnames) plus any OS-observed agent connections. The seed
// chat dials the fake gateway on loopback, so the summary must
// name 127.0.0.1 as a guard dial; the summary carries hosts and
// process names only, never content.
func TestHeartbeatCarriesConnectionSummary(t *testing.T) {
	gw := &fakeGateway{}
	srv, s := startSidecarServer(t, gw, sidecar.Config{HeartbeatIntervalSecs: 1})
	srv.StartBackground()
	if code, _ := postChat(t, s.URL, "tok", "mock-eco", "hello"); code != 200 {
		t.Fatalf("seed chat: got %d", code)
	}
	waitFor(t, "connection summary heartbeat", func() bool {
		if gw.heartbeatCount() == 0 {
			return false
		}
		var body struct {
			Conns []egress.ConnectionSummary `json:"egress_connections"`
		}
		if json.Unmarshal([]byte(gw.lastHeartbeat()), &body) != nil {
			return false
		}
		for _, c := range body.Conns {
			if c.Endpoint == "127.0.0.1" && c.Source == "guard" && c.Hits >= 1 {
				return true
			}
		}
		return false
	})
	var body struct {
		Conns []egress.ConnectionSummary `json:"egress_connections"`
	}
	if err := json.Unmarshal([]byte(gw.lastHeartbeat()), &body); err != nil {
		t.Fatal(err)
	}
	for _, c := range body.Conns {
		if err := c.Validate(); err != nil {
			t.Fatalf("heartbeat carries an invalid summary %+v: %v", c, err)
		}
		if c.Source != egress.SourceGuard && c.Source != egress.SourceOS {
			t.Fatalf("unknown connection source %q", c.Source)
		}
	}
}
