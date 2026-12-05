package egress_test

import (
	"strconv"
	"testing"

	"github.com/myjnathan/agentgate/internal/egress"
)

func TestCheckDomain(t *testing.T) {
	entries := []egress.Entry{
		{Kind: "domain", Value: "api.example.com"},
		{Kind: "domain", Value: ".corp.example.net"},
	}
	cases := []struct {
		host string
		want bool
	}{
		{"api.example.com", true},
		{"API.EXAMPLE.COM", true},      // case-insensitive
		{"api.example.com.", true},     // trailing dot
		{"api.example.com:8443", true}, // port stripped
		{"eu.api.example.com", true},   // subdomain of an entry
		{"api.example.com.evil.com", false},
		{"notapi.example.com", false},
		{"example.com", false}, // the entry is deeper than the host
		{"corp.example.net", true},
		{"x.corp.example.net", true}, // leading-dot spelling = same rule
		{"other.example.net", false},
		{"api.openai.com", false},
		{"", false},
	}
	for _, c := range cases {
		if got := egress.Check(entries, c.host, "managed"); got != c.want {
			t.Errorf("Check(%q) = %v, want %v", c.host, got, c.want)
		}
	}
}

func TestCheckLoopbackAlwaysAllowed(t *testing.T) {
	for _, h := range []string{"127.0.0.1", "127.0.0.1:8899", "127.9.8.7", "::1", "[::1]:8080", "localhost", "LOCALHOST"} {
		if !egress.Check(nil, h, "managed") {
			t.Errorf("Check(%q) = false, want true (loopback is the managed path)", h)
		}
	}
}

func TestCheckCIDR(t *testing.T) {
	entries := []egress.Entry{{Kind: "cidr", Value: "10.0.0.0/8"}}
	for _, h := range []string{"10.1.2.3", "10.255.255.255"} {
		if !egress.Check(entries, h, "byoa") {
			t.Errorf("Check(%q) = false, want true", h)
		}
	}
	for _, h := range []string{"11.0.0.1", "192.168.1.1", "api.example.com"} {
		if egress.Check(entries, h, "byoa") {
			t.Errorf("Check(%q) = true, want false", h)
		}
	}
	// An IPv6 network matches IPv6 hosts only.
	v6 := []egress.Entry{{Kind: "cidr", Value: "fd00::/8"}}
	if !egress.Check(v6, "fd00::1", "managed") || egress.Check(v6, "10.0.0.1", "managed") {
		t.Errorf("IPv6 CIDR matching wrong")
	}
}

func TestCheckTierScope(t *testing.T) {
	entries := []egress.Entry{
		{Kind: "domain", Value: "mgmt.example.com", Tier: "managed"},
		{Kind: "domain", Value: "open.example.com"}, // all tiers
	}
	if !egress.Check(entries, "mgmt.example.com", "managed") {
		t.Errorf("managed entry must allow managed tier")
	}
	if egress.Check(entries, "mgmt.example.com", "byoa") {
		t.Errorf("managed-only entry must not allow byoa tier")
	}
	if !egress.Check(entries, "open.example.com", "byoa") {
		t.Errorf("unscoped entry must allow any tier")
	}
}

func TestValidateEntry(t *testing.T) {
	bad := []egress.Entry{
		{Kind: "host", Value: "example.com"},
		{Kind: "domain", Value: "exa mple.com"},
		{Kind: "domain", Value: "api.example.com:8443"},
		{Kind: "domain", Value: "*.example.com"},
		{Kind: "domain", Value: "例子.com"},
		{Kind: "domain", Value: ""},
		{Kind: "cidr", Value: "10.0.0.0/33"},
		{Kind: "cidr", Value: "10.0.0.1"},
		{Kind: "domain", Value: "example.com", Tier: "admin"},
		{Kind: "domain", Value: "example.com", Note: string(make([]byte, 201))},
	}
	for _, e := range bad {
		if err := egress.ValidateEntry(e); err == nil {
			t.Errorf("ValidateEntry(%+v) = nil, want error", e)
		}
	}
	good := []egress.Entry{
		{Kind: "domain", Value: "api.example.com"},
		{Kind: "domain", Value: ".api.example.com"},
		{Kind: "domain", Value: "API.EXAMPLE.COM"},
		{Kind: "cidr", Value: "10.0.0.0/8"},
		{Kind: "cidr", Value: "fd00::/8"},
		{Kind: "domain", Value: "example.com", Tier: "byoa", Source: "manual", Note: "gateway"},
	}
	for _, e := range good {
		if err := egress.ValidateEntry(e); err != nil {
			t.Errorf("ValidateEntry(%+v) = %v, want nil", e, err)
		}
	}
}

func TestValidatePolicyDuplicatesAndCap(t *testing.T) {
	dup := egress.Policy{Enabled: true, Entries: []egress.Entry{
		{Kind: "domain", Value: "api.example.com"},
		{Kind: "domain", Value: "API.EXAMPLE.COM."},
	}}
	if err := egress.ValidatePolicy(dup); err == nil {
		t.Errorf("duplicate entries (case/trailing-dot variants) must be rejected")
	}
	many := egress.Policy{Enabled: true}
	for i := 0; i < egress.MaxEntries+1; i++ {
		many.Entries = append(many.Entries, egress.Entry{Kind: "domain", Value: "host" + strconv.Itoa(i) + ".example.com"})
	}
	if err := egress.ValidatePolicy(many); err == nil {
		t.Errorf("over-cap policy must be rejected")
	}
}

// TestActionOrDefault covers the F45 slice 3 disposition: empty
// means downgrade (the F40 config_action default); each rung is a
// valid policy value and anything else is rejected at the policy
// gate, never stored.
func TestActionOrDefault(t *testing.T) {
	if got := egress.ActionOrDefault(egress.Policy{}); got != "downgrade" {
		t.Errorf("empty action = %q, want downgrade", got)
	}
	for _, a := range []string{"observe", "warn", "downgrade", "block_sensitive"} {
		p := egress.Policy{Enabled: true, Action: a}
		if got := egress.ActionOrDefault(p); got != a {
			t.Errorf("ActionOrDefault(%q) = %q", a, got)
		}
		if err := egress.ValidatePolicy(p); err != nil {
			t.Errorf("ValidatePolicy(action %q) = %v, want nil", a, err)
		}
	}
	if err := egress.ValidatePolicy(egress.Policy{Enabled: true, Action: "ban"}); err == nil {
		t.Errorf("unknown action must be rejected")
	}
	if err := egress.ValidatePolicy(egress.Policy{Enabled: true, Action: "DOWNGRADE"}); err == nil {
		t.Errorf("action values are lowercase-only")
	}
}

func TestChannelHosts(t *testing.T) {
	got := egress.ChannelHosts([]string{
		"https://api.example.com/v1",
		"https://API.example.com/other", // dedupes with the first
		"http://127.0.0.1:8080/v1",      // kept: visible in the list
		"not a url :::",
		"",
		"https://llm.corp.example:8443",
	})
	want := []string{"127.0.0.1", "api.example.com", "llm.corp.example"}
	if len(got) != len(want) {
		t.Fatalf("ChannelHosts = %v, want %d entries %v", got, len(want), want)
	}
	for i, e := range got {
		if e.Value != want[i] || e.Kind != "domain" || e.Source != "channel" {
			t.Errorf("ChannelHosts()[%d] = %+v, want value %q source channel", i, e, want[i])
		}
	}
}

func TestEffectiveEntries(t *testing.T) {
	p := egress.Policy{Enabled: true, Entries: []egress.Entry{
		{Kind: "domain", Value: "gw.corp.example", Note: "gateway"},
	}}
	eff := egress.EffectiveEntries(p, []string{"https://api.example.com/v1", "https://gw.corp.example/v1"})
	if len(eff) != 2 {
		t.Fatalf("EffectiveEntries = %v, want 2 entries", eff)
	}
	// The manual gateway entry wins over the channel-derived twin.
	for _, e := range eff {
		if e.Value == "gw.corp.example" && (e.Source != "manual" || e.Note != "gateway") {
			t.Errorf("manual entry must win the dedupe: %+v", e)
		}
	}
	// Disabled policy => empty list (feature off, not deny-all).
	if got := egress.EffectiveEntries(egress.Policy{Enabled: false}, []string{"https://api.example.com/v1"}); len(got) != 0 {
		t.Errorf("disabled policy must yield no entries, got %v", got)
	}
	// Nil policy => default (enabled, no manual entries).
	if got := egress.EffectiveEntries(egress.PolicyOrDefault(nil), []string{"https://api.example.com/v1"}); len(got) != 1 {
		t.Errorf("default policy must yield the channel host, got %v", got)
	}
}

func TestEvaluateEndpoint(t *testing.T) {
	entries := []egress.Entry{{Kind: "domain", Value: "api.example.com"}}
	host, allowed, judged := egress.EvaluateEndpoint(entries, "https://api.example.com/v1", "managed")
	if host != "api.example.com" || !allowed || !judged {
		t.Errorf("EvaluateEndpoint(allowlisted) = %q %v %v, want api.example.com true true", host, allowed, judged)
	}
	host, allowed, judged = egress.EvaluateEndpoint(entries, "https://api.openai.com/v1", "managed")
	if host != "api.openai.com" || allowed || !judged {
		t.Errorf("EvaluateEndpoint(off-list) = %q %v %v, want api.openai.com false true", host, allowed, judged)
	}
	// Empty endpoint: no evidence, never a failure (F40 rule).
	if _, _, judged := egress.EvaluateEndpoint(entries, "", "managed"); judged {
		t.Errorf("empty endpoint must be unjudged")
	}
	// Unparseable endpoint: judged, not allowed (fail-closed), no host.
	if host, allowed, judged := egress.EvaluateEndpoint(entries, "://bad url", "managed"); host != "" || allowed || !judged {
		t.Errorf("EvaluateEndpoint(garbage) = %q %v %v, want \"\" false true", host, allowed, judged)
	}
	// Loopback gateway URL is the managed path.
	if _, allowed, _ := egress.EvaluateEndpoint(entries, "http://127.0.0.1:8899", "managed"); !allowed {
		t.Errorf("loopback endpoint must be allowed")
	}
}
