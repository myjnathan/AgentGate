// Package egress implements the terminal-side network egress allowlist
// (backlog F45, slice 1): the list of endpoints a managed agent stack
// is allowed to dial. The gateway side already constrains model
// traffic to configured channels (F1/F17); the terminal side had no
// equivalent — an employee who repoints an agent (or ag-guard
// itself) at a public model endpoint bypasses the gateway entirely,
// and the platform could only notice the traffic disappearing.
//
// The policy is a default-deny allowlist of endpoint entries
// (domain or CIDR, optionally scoped to one agent tier). The
// effective list is the manual entries plus the hosts derived from
// the channel registry — the two registries can never disagree about
// which model endpoints exist (F45 item 4). Loopback is always
// allowed: the managed path runs through the local sidecar/gateway
// on 127.0.0.1. The gateway's own public hostname is not magic and
// must be added as a manual entry (the admin page offers a
// one-click "add current gateway host", which is the address the
// admin console itself runs on).
//
// Enforcement is split the way F40 splits config-baseline
// enforcement: the sidecar self-checks its configured gateway URL
// against the snapshot list and refuses to forward when it is
// off-list (local, fail-closed), while the server judges every
// heartbeat's reported model endpoint against its own effective
// list, so an old or tampered sidecar is still caught. There is no
// kernel-level traffic interception — an employee with admin rights
// can bypass the managed path with another network channel, and
// that boundary is documented in docs/egress-allowlist.md.
package egress

import (
	"fmt"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ReasonNotAllowlisted is the terminal drift reason for an endpoint
// outside the egress allowlist (F45 slice 1).
const ReasonNotAllowlisted = "egress_endpoint_not_allowlisted"

// MaxEntries caps the manual entries in one policy: enough for a
// company's gateway + approved endpoints, small enough to keep the
// snapshot and the admin page readable.
const MaxEntries = 128

const (
	// KindDomain matches a hostname (exact, or any subdomain of it).
	KindDomain = "domain"
	// KindCIDR matches an IP address inside the network.
	KindCIDR = "cidr"

	// SourceManual is an entry an admin typed in; SourceChannel is
	// one derived from a channel's base URL (F45 item 4).
	SourceManual  = "manual"
	SourceChannel = "channel"

	// TierManaged / TierByoa scope an entry to one agent tier.
	// An empty Tier applies to every tier.
	TierManaged = "managed"
	TierByoa    = "byoa"
)

// Entry is one allowlisted endpoint.
type Entry struct {
	Kind   string `json:"kind"` // domain | cidr
	Value  string `json:"value"`
	Tier   string `json:"tier,omitempty"`   // "" = all tiers
	Source string `json:"source,omitempty"` // manual | channel
	Note   string `json:"note,omitempty"`
}

// Policy is the persisted egress policy: the manual entries plus
// the enabled flag, plus the disposition (slice 3) applied when a
// terminal drifts — the same four-rung ladder F38/F40 use
// (observe / warn / downgrade / block_sensitive, empty = downgrade).
// Channel-derived entries are computed at read time, never stored.
type Policy struct {
	Enabled   bool      `json:"enabled"`
	Entries   []Entry   `json:"entries,omitempty"`
	Action    string    `json:"action,omitempty"`
	UpdatedAt time.Time `json:"updated_at,omitempty"`
	UpdatedBy string    `json:"updated_by,omitempty"`
}

// ActionOrDefault returns the policy's drift disposition, defaulting
// to downgrade (the F40 config_action default) when unset.
func ActionOrDefault(p Policy) string {
	if p.Action == "" {
		return "downgrade"
	}
	return p.Action
}

// DefaultPolicy is the out-of-the-box policy: enforcement on, no
// manual entries. The effective list is still non-empty — loopback
// plus the channel hosts — so a fresh install keeps working.
func DefaultPolicy() Policy {
	return Policy{Enabled: true}
}

// PolicyOrDefault returns p when set, the default policy otherwise
// (old snapshots predate the field).
func PolicyOrDefault(p *Policy) Policy {
	if p == nil {
		return DefaultPolicy()
	}
	return *p
}

// ValidateEntry checks one entry's shape.
func ValidateEntry(e Entry) error {
	switch e.Kind {
	case KindDomain:
		if _, err := NormalizeDomain(e.Value); err != nil {
			return err
		}
	case KindCIDR:
		if _, _, err := net.ParseCIDR(strings.TrimSpace(e.Value)); err != nil {
			return fmt.Errorf("invalid CIDR %q", e.Value)
		}
	default:
		return fmt.Errorf("invalid egress kind %q (domain|cidr)", e.Kind)
	}
	switch e.Tier {
	case "", TierManaged, TierByoa:
	default:
		return fmt.Errorf("invalid egress tier %q (managed|byoa)", e.Tier)
	}
	switch e.Source {
	case "", SourceManual, SourceChannel:
	default:
		return fmt.Errorf("invalid egress source %q", e.Source)
	}
	if len(e.Note) > 200 {
		return fmt.Errorf("egress note too long (max 200 characters)")
	}
	return nil
}

// ValidatePolicy checks a whole policy: entry shapes, the cap, no
// duplicate (kind, value, tier) triples, and a known disposition.
func ValidatePolicy(p Policy) error {
	switch p.Action {
	case "", "observe", "warn", "downgrade", "block_sensitive":
	default:
		return fmt.Errorf("invalid egress action %q (observe|warn|downgrade|block_sensitive)", p.Action)
	}
	if len(p.Entries) > MaxEntries {
		return fmt.Errorf("too many egress entries (max %d)", MaxEntries)
	}
	seen := map[string]bool{}
	for _, e := range p.Entries {
		if err := ValidateEntry(e); err != nil {
			return err
		}
		key := entryKey(e)
		if seen[key] {
			return fmt.Errorf("duplicate egress entry %q", e.Value)
		}
		seen[key] = true
	}
	return nil
}

// entryKey is the dedupe identity: kind + normalized value + tier.
func entryKey(e Entry) string {
	v := e.Value
	if e.Kind == KindDomain {
		if n, err := NormalizeDomain(v); err == nil {
			v = n
		}
	} else if e.Kind == KindCIDR {
		if _, n, err := net.ParseCIDR(strings.TrimSpace(v)); err == nil {
			v = n.String()
		}
	}
	return e.Kind + "\x00" + v + "\x00" + e.Tier
}

// NormalizeDomain lowercases a domain, drops a trailing dot and a
// leading dot (a leading dot is the subdomain-wildcard spelling and
// means the same as the bare domain: both match the domain and its
// subdomains). It rejects ports, wildcards, empty labels and
// non-ASCII names (no IDNA in this slice).
func NormalizeDomain(value string) (string, error) {
	v := strings.ToLower(strings.TrimSpace(value))
	v = strings.TrimSuffix(v, ".")
	v = strings.TrimPrefix(v, ".")
	if v == "" || len(v) > 253 {
		return "", fmt.Errorf("invalid domain %q", value)
	}
	if strings.ContainsAny(v, ":/*?#@") {
		return "", fmt.Errorf("invalid domain %q", value)
	}
	for _, label := range strings.Split(v, ".") {
		if len(label) == 0 || len(label) > 63 {
			return "", fmt.Errorf("invalid domain %q", value)
		}
		for _, r := range label {
			if r > 127 || !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
				return "", fmt.Errorf("invalid domain %q", value)
			}
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return "", fmt.Errorf("invalid domain %q", value)
		}
	}
	return v, nil
}

// NormalizeHost extracts the host from a raw host[:port] or URL
// host, lowercased, without brackets or a trailing dot. It is the
// single funnel for everything the matcher sees, so a host written
// two ways can never dodge the list.
func NormalizeHost(raw string) (string, error) {
	h := strings.TrimSpace(raw)
	if h == "" {
		return "", fmt.Errorf("empty host")
	}
	// A full URL sneaks in here when a caller passes a model
	// endpoint instead of a host: take the host part, not the
	// scheme or path.
	if strings.Contains(h, "://") {
		u, err := url.Parse(h)
		if err != nil || u.Host == "" {
			return "", fmt.Errorf("invalid host %q", raw)
		}
		h = u.Host
	}
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	h = strings.Trim(h, "[]")
	h = strings.ToLower(strings.TrimSuffix(h, "."))
	if h == "" {
		return "", fmt.Errorf("empty host")
	}
	return h, nil
}

// isLoopback reports whether host is the managed local path: the
// sidecar and a local gateway both live on loopback, so loopback is
// always in the effective list and never needs an entry.
func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}
	return ip.IsLoopback()
}

// Check reports whether host (already normalized or raw — it is
// normalized here) may be dialled under entries at the given tier.
// Loopback is always allowed. A domain entry matches the domain
// and any subdomain of it; a CIDR entry matches an IP inside the
// network. An entry scoped to a tier only applies to that tier.
func Check(entries []Entry, host, tier string) bool {
	h, err := NormalizeHost(host)
	if err != nil {
		return false
	}
	if isLoopback(h) {
		return true
	}
	for _, e := range entries {
		if e.Tier != "" && e.Tier != tier {
			continue
		}
		switch e.Kind {
		case KindDomain:
			d, err := NormalizeDomain(e.Value)
			if err != nil {
				continue
			}
			if h == d || strings.HasSuffix(h, "."+d) {
				return true
			}
		case KindCIDR:
			_, n, err := net.ParseCIDR(strings.TrimSpace(e.Value))
			if err != nil {
				continue
			}
			if ip := net.ParseIP(h); ip != nil && n.Contains(ip) {
				return true
			}
		}
	}
	return false
}

// EvaluateEndpoint parses a model endpoint URL and checks its host
// against the effective list. It returns the host ("" when the URL
// has none), whether it is allowed, and whether there was anything
// to judge at all (an empty endpoint carries no evidence — the
// caller reports unverified, never failed — the F40 rule).
func EvaluateEndpoint(entries []Entry, rawURL, tier string) (host string, allowed, judged bool) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return "", false, false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "", false, true
	}
	h, err := NormalizeHost(u.Host)
	if err != nil {
		return "", false, true
	}
	return h, Check(entries, h, tier), true
}

// ChannelHosts derives allowlist entries from channel base URLs
// (F45 item 4: the egress list reuses the channel registry, it does
// not build a second endpoint registry). Disabled channels are the
// caller's job to filter out — this function only reads URLs.
// Unparseable URLs are skipped, never fatal: a bad channel URL must
// not take the whole list down.
func ChannelHosts(baseURLs []string) []Entry {
	seen := map[string]bool{}
	var out []Entry
	for _, raw := range baseURLs {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || u.Host == "" {
			continue
		}
		h, err := NormalizeHost(u.Host)
		if err != nil || h == "" {
			continue
		}
		if seen[h] {
			continue
		}
		seen[h] = true
		out = append(out, Entry{Kind: KindDomain, Value: h, Source: SourceChannel})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Value < out[j].Value })
	return out
}

// NormalizeEntries sorts and dedupes entries (manual first on a
// conflict) so the same policy always snapshots the same way.
func NormalizeEntries(entries []Entry) []Entry {
	seen := map[string]bool{}
	var out []Entry
	// Manual entries first: on a kind+value+tier conflict the
	// admin's entry (with its note) wins over a derived one.
	for _, e := range entries {
		if e.Source != SourceChannel {
			if k := entryKey(e); !seen[k] {
				seen[k] = true
				out = append(out, e)
			}
		}
	}
	for _, e := range entries {
		if e.Source == SourceChannel {
			if k := entryKey(e); !seen[k] {
				seen[k] = true
				out = append(out, e)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Kind != out[j].Kind {
			return out[i].Kind < out[j].Kind
		}
		if out[i].Value != out[j].Value {
			return out[i].Value < out[j].Value
		}
		return out[i].Tier < out[j].Tier
	})
	return out
}

// EffectiveEntries is the list the server and the sidecar actually
// enforce: the policy's manual entries plus the channel-derived
// hosts. When the policy is disabled the list is empty and the
// caller must treat that as "feature off", not "deny everything".
func EffectiveEntries(p Policy, baseURLs []string) []Entry {
	if !p.Enabled {
		return nil
	}
	combined := append([]Entry(nil), p.Entries...)
	for i := range combined {
		if combined[i].Source == "" {
			combined[i].Source = SourceManual
		}
	}
	combined = append(combined, ChannelHosts(baseURLs)...)
	return NormalizeEntries(combined)
}
