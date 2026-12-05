package egress_test

import (
	"testing"

	"github.com/myjnathan/agentgate/internal/egress"
)

func TestConnectionValidate(t *testing.T) {
	ok := egress.ConnectionSummary{Endpoint: "api.example.com", Process: "codex", Hits: 2, Source: "guard"}
	if err := ok.Validate(); err != nil {
		t.Fatalf("valid summary rejected: %v", err)
	}
	cases := []egress.ConnectionSummary{
		{Endpoint: "", Source: "guard"},
		{Endpoint: "x", Process: "p", Source: "sidecar"},
		{Endpoint: "x", Hits: -1, Source: "os"},
		{Endpoint: "x", Process: "0123456789012345678901234567890123456789012345678901234567890123456789", Source: "os"},
	}
	for _, c := range cases {
		if err := c.Validate(); err == nil {
			t.Fatalf("invalid summary accepted: %+v", c)
		}
	}
	if err := egress.ValidateConnections(make([]egress.ConnectionSummary, egress.MaxConnectionsPerHeartbeat+1)); err == nil {
		t.Fatal("over-cap summaries accepted")
	}
}

func TestNormalizeConnections(t *testing.T) {
	in := []egress.ConnectionSummary{
		{Endpoint: "b.example", Process: "codex", Hits: 1, Source: "guard"},
		{Endpoint: "a.example", Hits: 3, Source: "guard"},
		{Endpoint: "b.example", Process: "codex", Hits: 2, Source: "guard"},
		{Endpoint: "a.example", Hits: 1, Source: "os"},
		{Endpoint: "", Source: "guard"}, // invalid: dropped
	}
	out := egress.NormalizeConnections(in)
	if len(out) != 3 {
		t.Fatalf("got %d entries, want 3: %+v", len(out), out)
	}
	// Sorted by endpoint, then process, then source; hits summed.
	if out[0].Endpoint != "a.example" || out[0].Source != "guard" || out[0].Hits != 3 {
		t.Fatalf("first entry wrong: %+v", out[0])
	}
	if out[1].Endpoint != "a.example" || out[1].Source != "os" || out[1].Hits != 1 {
		t.Fatalf("second entry wrong: %+v", out[1])
	}
	if out[2].Endpoint != "b.example" || out[2].Hits != 3 {
		t.Fatalf("third entry wrong (hits not summed): %+v", out[2])
	}
}

func TestJudgeConnections(t *testing.T) {
	entries := []egress.Entry{
		{Kind: "domain", Value: "api.example.com"},
		{Kind: "cidr", Value: "10.20.0.0/16", Tier: "managed"},
	}
	conns := []egress.ConnectionSummary{
		{Endpoint: "api.example.com", Process: "codex", Hits: 2, Source: "guard"},
		{Endpoint: "sub.api.example.com", Hits: 1, Source: "guard"},
		{Endpoint: "10.20.3.4", Process: "codex", Hits: 1, Source: "os"},
		{Endpoint: "203.0.113.9", Process: "codex", Hits: 1, Source: "os"},
		{Endpoint: "rogue.example", Process: "codex", Hits: 1, Source: "guard"},
		{Endpoint: "127.0.0.1", Hits: 5, Source: "os"}, // loopback always allowed
	}
	judged, off := egress.JudgeConnections(entries, conns, "managed")
	if len(judged) != len(conns) {
		t.Fatalf("judged %d, want %d", len(judged), len(conns))
	}
	wantAllowed := []bool{true, true, true, false, false, true}
	for i, w := range wantAllowed {
		if judged[i].Allowed != w {
			t.Fatalf("entry %d (%s) allowed=%v, want %v", i, judged[i].Endpoint, judged[i].Allowed, w)
		}
	}
	if len(off) != 2 || off[0] != "203.0.113.9" || off[1] != "rogue.example" {
		t.Fatalf("off-list = %v, want [203.0.113.9 rogue.example]", off)
	}
	// Tier scoping: the 10.20/16 CIDR is managed-only, so a BYOA
	// terminal's connection to it is off-list.
	_, offByoa := egress.JudgeConnections(entries, conns, "byoa")
	found := false
	for _, h := range offByoa {
		if h == "10.20.3.4" {
			found = true
		}
	}
	if !found {
		t.Fatalf("tier-scoped CIDR did not drift a BYOA terminal: %v", offByoa)
	}
	// An IP endpoint never matches a domain entry: no reverse DNS
	// is attempted, so the IP of an allowlisted domain is
	// off-list by design (the admin judges it from the process).
	_, offIP := egress.JudgeConnections(
		[]egress.Entry{{Kind: "domain", Value: "api.example.com"}},
		[]egress.ConnectionSummary{{Endpoint: "93.184.216.34", Process: "codex", Source: "os"}},
		"managed")
	if len(offIP) != 1 || offIP[0] != "93.184.216.34" {
		t.Fatalf("bare IP matched a domain entry: %v", offIP)
	}
}
