// Connection summaries (backlog F45, slice 2): the heartbeat no
// longer judges only the configured model endpoint (slice 1) — it
// also reports which endpoints this machine actually dialled since
// the last heartbeat, so a direct dial that bypasses the guard
// shows up as an off-list connection instead of silently vanishing
// from the gateway's view.
//
// Two sources, both domain-level summaries — never paths, query
// strings, credentials or content:
//
//   - "guard": hosts the ag-guard process itself dialled (its HTTP
//     client records every dial). These carry exact hostnames, so
//     they match domain entries precisely, and they are ground
//     truth next to the configured model endpoint, which is only a
//     claim the heartbeat repeats.
//   - "os": endpoints observed in the local TCP table (Linux only
//     in this slice, best-effort) that belong to a known agent
//     process — the same "only agents" boundary as the F43
//     shadow-AI scan. These carry raw IPs (the table has no
//     hostnames), so they are judged by CIDR entries only; an IP
//     that belongs to an allowlisted domain still shows as
//     off-list, and the admin judges it from the process name.
//     No reverse DNS is attempted: PTR records are unreliable and
//     the lookup itself would leak.
//
// The server re-judges every entry against its own effective list
// (slice 1 rule: the server is authoritative, the sidecar's report
// is evidence). A heartbeat that reports no connections carries no
// evidence — old sidecars report nothing and never drift on this
// signal. Downgrade disposition for off-list connections is slice
// 3; this slice only records the drift and alerts on it.
package egress

import (
	"fmt"
	"sort"
	"strings"
)

const (
	// SourceGuard marks a summary entry for a host the sidecar
	// itself dialled.
	SourceGuard = "guard"
	// SourceOS marks a summary entry observed in the local TCP
	// table.
	SourceOS = "os"
)

// MaxConnectionsPerHeartbeat caps how many connection summaries
// one heartbeat may carry, so a hostile client cannot stuff the
// terminal inventory (same order as the F43 shadow cap of 32 and
// the F42 dir-read cap of 100).
const MaxConnectionsPerHeartbeat = 64

// ConnectionSummary is one endpoint a terminal dialled in the
// heartbeat window: a hostname (guard dials) or an IP (OS table
// observations), the agent process that owned it when known, and
// how many connections were seen. Allowed is set by the server
// when it judges the entry — the sidecar sends false and the
// server recomputes, so a stale or tampered verdict never sticks.
type ConnectionSummary struct {
	Endpoint string `json:"endpoint"`
	Process  string `json:"process,omitempty"`
	Hits     int    `json:"hits,omitempty"`
	Source   string `json:"source"`
	Allowed  bool   `json:"allowed"`
}

// Validate checks one summary's shape.
func (c ConnectionSummary) Validate() error {
	if len(c.Endpoint) == 0 || len(c.Endpoint) > 253 {
		return fmt.Errorf("connection endpoint must be 1-253 characters")
	}
	if len(c.Process) > 64 {
		return fmt.Errorf("connection process too long")
	}
	if c.Hits < 0 {
		return fmt.Errorf("connection hits must not be negative")
	}
	switch c.Source {
	case SourceGuard, SourceOS:
	default:
		return fmt.Errorf("connection source %q is invalid (guard|os)", c.Source)
	}
	return nil
}

// ValidateConnections checks a whole heartbeat's connection
// summaries: the cap plus each entry's shape.
func ValidateConnections(conns []ConnectionSummary) error {
	if len(conns) > MaxConnectionsPerHeartbeat {
		return fmt.Errorf("too many egress connections (max %d)", MaxConnectionsPerHeartbeat)
	}
	for _, c := range conns {
		if err := c.Validate(); err != nil {
			return err
		}
	}
	return nil
}

// connKey is the dedupe identity: endpoint + process + source.
// Hits are summed across duplicates; Allowed is recomputed by
// the server and never part of the identity.
func connKey(c ConnectionSummary) string {
	return strings.ToLower(c.Endpoint) + "\x00" + c.Process + "\x00" + c.Source
}

// NormalizeConnections dedupes a summary list (summing hits),
// sorts it deterministically, and truncates to the cap. The
// truncation keeps the sorted head, so the same input always
// keeps the same entries.
func NormalizeConnections(conns []ConnectionSummary) []ConnectionSummary {
	merged := map[string]*ConnectionSummary{}
	var order []string
	for _, c := range conns {
		if err := c.Validate(); err != nil {
			continue
		}
		k := connKey(c)
		if m, ok := merged[k]; ok {
			m.Hits += c.Hits
			continue
		}
		cp := c
		merged[k] = &cp
		order = append(order, k)
	}
	out := make([]ConnectionSummary, 0, len(order))
	for _, k := range order {
		out = append(out, *merged[k])
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		if out[i].Process != out[j].Process {
			return out[i].Process < out[j].Process
		}
		return out[i].Source < out[j].Source
	})
	if len(out) > MaxConnectionsPerHeartbeat {
		out = out[:MaxConnectionsPerHeartbeat]
	}
	return out
}

// JudgeConnections marks each summary entry allowed or not against
// the effective list at the given tier, and returns the off-list
// endpoints (sorted, deduped) alongside the judged list. The
// judged list keeps the input order of the normalized summaries;
// the off-list hosts are what the terminal record stores as drift
// and what the alert names. An IP endpoint can only match CIDR
// entries (and loopback, which Check always allows) — a domain
// entry never matches a bare IP, by design (see the package doc).
func JudgeConnections(entries []Entry, conns []ConnectionSummary, tier string) (judged []ConnectionSummary, offList []string) {
	judged = make([]ConnectionSummary, 0, len(conns))
	seen := map[string]bool{}
	for _, c := range conns {
		c.Allowed = Check(entries, c.Endpoint, tier)
		judged = append(judged, c)
		if !c.Allowed && !seen[c.Endpoint] {
			seen[c.Endpoint] = true
			offList = append(offList, c.Endpoint)
		}
	}
	sort.Strings(offList)
	return judged, offList
}
