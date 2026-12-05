// Package sidecar is the local privacy gateway (backlog F15): the
// endpoint-side half of AgentGate's two-layer desensitization.
//
// It runs on the employee machine as the `ag-guard` daemon, listening
// on 127.0.0.1, and sits between any desktop agent (anything that can
// point its model base URL at it) and the enterprise gateway:
//
//	desktop agent -> 127.0.0.1:18765 (ag-guard) -> enterprise gateway -> model
//
// Before a request leaves the machine it is scanned with the same
// detector the server uses (internal/guard): banned words block the
// request locally, PII/credential/custom findings are replaced with
// reversible placeholders. The placeholder -> original mapping lives
// only in memory for that one request and is never written to disk,
// never sent to the gateway, and never logged. The model response is
// restored on the way back, so the agent keeps working with real
// values while the upstream model only ever saw placeholders.
//
// Egress guard linkage: the sidecar dials exactly one origin — the
// configured enterprise gateway. It cannot forward anywhere else, so
// an agent pointed at the sidecar cannot reach a public model API
// directly; combined with the OS firewall templates in
// endpoint/egress (which restrict the agent process to the gateway
// and 127.0.0.1), this is the "可预防" half of the managed tier.
//
// Borrowed method (no code copied): Calcium-Ion/AstrLink's local
// privacy gateway — on-device detection, warn/block/redact policies,
// placeholder mapping kept on-device, response restoration, and a
// dry-run mode that only records findings. AstrLink's privacy engine
// is a Go core plus a Rust ONNX worker; detection here reuses this
// repository's own internal/guard instead, and the proxy, mapping
// lifecycle and streaming restore are implemented here in plain Go
// (standard library only).
//
// F23 adds the continuous-inventory half: the sidecar reports a
// periodic heartbeat (version / config hash / binary hash / plugin
// list) so the platform keeps a live terminal record instead of a
// login-time snapshot, and it caches the server policy (banned /
// custom words, dry-run, offline max level) on disk. While the
// gateway is unreachable it keeps enforcing the cached policy and
// fails closed above the offline max level (IP-guard's offline
// policy cache is the model); decisions made offline are buffered
// and backfilled through the next heartbeat.
//
// F42 adds the managed file-read proxy: POST /v1/files/read
// enforces the directory x tier policy (allow / summary-only /
// deny) from the same folder registry F18 indexes, and reports
// each decision through the heartbeat so reads are audited
// server-side without file names or content leaving the machine.
//
// F41 slice 2 adds the employee confirmation channel: a managed
// agent's suspended high-risk call waits for a human, and the
// employee is that human. GET /confirmations (loopback only) is
// the local page where the employee approves or denies their own
// token's pending calls; the daemon also polls the gateway after
// every heartbeat tick and logs each newly-seen pending
// confirmation, so the employee notices it in the daemon log.
// This is a pull page, not an OS-level popup: a Go daemon has no
// portable way to pop a window, and the page + log line are the
// honest form of "弹出" here.
//
// This round is rule-based detection only (blueprint: "sidecar 先只
// 做规则检测"); local-model detection is a later round.
package sidecar

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/myjnathan/agentgate/internal/dirpol"
	"github.com/myjnathan/agentgate/internal/egress"
	"github.com/myjnathan/agentgate/internal/folderkb"
	"github.com/myjnathan/agentgate/internal/guard"
	"github.com/myjnathan/agentgate/internal/shadow"
	"github.com/myjnathan/agentgate/internal/store"
	"github.com/myjnathan/agentgate/internal/terminal"
)

// Version is reported in the X-AgentGate-Sidecar header and /status.
const Version = "0.1.0"

// SidecarHeader is the header value the sidecar sends upstream so
// the gateway can record in audit that a call was endpoint-processed.
const SidecarHeader = "ag-guard/" + Version

// DefaultListen is the loopback address the daemon binds to.
const DefaultListen = "127.0.0.1:18765"

// Config configures one sidecar daemon.
type Config struct {
	// GatewayURL is the enterprise gateway base URL, the only origin
	// this daemon ever dials (egress guard by construction).
	GatewayURL string `json:"gateway_url"`
	// Listen is the loopback listen address, host:port.
	Listen string `json:"listen,omitempty"`
	// BannedWords block the request locally (never leaves the machine).
	BannedWords []string `json:"banned_words,omitempty"`
	// CustomWords are enterprise-sensitive words treated as confidential.
	CustomWords []string `json:"custom_words,omitempty"`
	// DryRun records findings but never blocks or redacts (rollout
	// mode: measure false positives before enforcing).
	DryRun bool `json:"dry_run,omitempty"`
	// AgentType identifies this endpoint's agent in heartbeats
	// ("dsh", "claude-code", ...). The server overwrites it from
	// the bearer token, so it is only a label when no token has
	// been seen yet; empty means "other".
	AgentType string `json:"agent_type,omitempty"`
	// Plugins are the agent's installed plugins, reported in
	// heartbeats so drift can judge them against the F14 policy.
	Plugins []string `json:"plugins,omitempty"`
	// HeartbeatIntervalSecs is the terminal heartbeat period
	// (backlog F23). 0 = default 60s; negative disables heartbeats.
	HeartbeatIntervalSecs int `json:"heartbeat_interval_seconds,omitempty"`
	// PolicyCachePath is where the cached server policy snapshot
	// lives (backlog F23). Empty disables the disk cache: the
	// sidecar then enforces only its startup word lists until a
	// refresh succeeds. The file holds word lists and a dry-run
	// flag — no secret — and is written 0600.
	PolicyCachePath string `json:"policy_cache_path,omitempty"`
	// AgentTier is this endpoint's agent tier (managed|byoa), used
	// by the directory access policy (backlog F42) until a
	// heartbeat reports the server-authoritative tier. Empty
	// means byoa (fail-closed: the least privilege).
	AgentTier string `json:"agent_tier,omitempty"`
	// Directories binds local directories to registered folder
	// names (backlog F42). Levels come from the server policy
	// snapshot; the binding itself is endpoint deployment config
	// (the same shared folder is mounted at different paths on
	// different machines).
	Directories []dirpol.Binding `json:"directories,omitempty"`
}

// Validate checks the config. The gateway URL must be an http(s)
// URL without embedded credentials, and must not point back at the
// sidecar's own listen address (a forwarding loop).
func (c Config) Validate() error {
	if c.GatewayURL == "" {
		return fmt.Errorf("gateway_url is required")
	}
	u, err := url.Parse(c.GatewayURL)
	if err != nil {
		return fmt.Errorf("invalid gateway_url: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("gateway_url must be http(s)")
	}
	if u.User != nil {
		return fmt.Errorf("gateway_url must not embed credentials")
	}
	if u.Host == "" {
		return fmt.Errorf("gateway_url must have a host")
	}
	listen := c.Listen
	if listen == "" {
		listen = DefaultListen
	}
	if _, _, err := net.SplitHostPort(listen); err != nil {
		return fmt.Errorf("invalid listen address: %w", err)
	}
	// Loop check: gateway origin == sidecar listen address.
	gwHost := strings.ToLower(u.Host)
	if gwHost == strings.ToLower(listen) {
		return fmt.Errorf("gateway_url points back at the sidecar itself (%s)", listen)
	}
	switch c.AgentTier {
	case "", "managed", "byoa":
	default:
		return fmt.Errorf("agent_tier must be managed|byoa")
	}
	if err := dirpol.ValidateBindings(c.Directories); err != nil {
		return err
	}
	return nil
}

// LoadConfigFile reads a JSON config file. A missing file is not an
// error: the caller falls back to flags/environment defaults.
func LoadConfigFile(path string) (Config, error) {
	var c Config
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, fmt.Errorf("invalid sidecar config %s: %w", path, err)
	}
	return c, nil
}

// WriteDirectoryBindings merges directory bindings into a sidecar
// config file (backlog F42 slice 3: ag-setup writes guard.json so
// employees never hand-edit JSON to bind their local folders).
//
// The existing file is loaded when present and every other field is
// preserved untouched; a missing file is created with the given
// gateway URL as its gateway_url. A binding for a path that is
// already bound replaces that binding's folder; new paths append.
// The merged config is validated before anything is written, and
// the write is atomic (temp file + rename, 0600) following
// savePolicyCache, so a failed validation or write never leaves a
// half-written guard.json behind. The merged bindings are returned.
//
// The gatewayURL argument only fills an empty gateway_url; an
// existing value is authoritative and is never overwritten — the
// endpoint operator's sidecar target wins over the setup-time
// server. Bindings are deployment config, not attestation evidence:
// they are not part of the F14 config hash.
func WriteDirectoryBindings(path, gatewayURL string, bindings []dirpol.Binding) ([]dirpol.Binding, error) {
	if len(bindings) == 0 {
		return nil, fmt.Errorf("no directory bindings to write")
	}
	if err := dirpol.ValidateBindings(bindings); err != nil {
		return nil, err
	}
	cfg := Config{GatewayURL: gatewayURL, Listen: DefaultListen}
	if b, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(b, &cfg); err != nil {
			return nil, fmt.Errorf("invalid sidecar config %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if cfg.GatewayURL == "" {
		cfg.GatewayURL = gatewayURL
	}
	if cfg.Listen == "" {
		cfg.Listen = DefaultListen
	}
	cfg.Directories = mergeBindings(cfg.Directories, bindings)
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return nil, err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, err
	}
	return cfg.Directories, nil
}

// mergeBindings replaces same-path bindings (by cleaned path) and
// appends new ones, preserving the existing order otherwise.
func mergeBindings(existing, added []dirpol.Binding) []dirpol.Binding {
	merged := append([]dirpol.Binding(nil), existing...)
	for _, b := range added {
		clean := filepath.Clean(b.Path)
		replaced := false
		for i := range merged {
			if filepath.Clean(merged[i].Path) == clean {
				merged[i] = dirpol.Binding{Path: clean, Folder: b.Folder}
				replaced = true
				break
			}
		}
		if !replaced {
			merged = append(merged, dirpol.Binding{Path: clean, Folder: b.Folder})
		}
	}
	return merged
}

// Decision is one local policy decision. It carries categories and
// kinds only — never the matched text.
type Decision struct {
	Time       time.Time `json:"time"`
	Decision   string    `json:"decision"` // allow | redact | block | dry_run | offline_blocked | offline_unreachable
	Categories []string  `json:"categories,omitempty"`
	Model      string    `json:"model,omitempty"`
	DataLevel  string    `json:"data_level,omitempty"`
}

// Counters are the sidecar's local audit: counts only, no content.
type Counters struct {
	Requests         int64            `json:"requests"`
	Forwarded        int64            `json:"forwarded"`
	BlockedLocal     int64            `json:"blocked_local"`
	RedactedRequests int64            `json:"redacted_requests"`
	RestoredValues   int64            `json:"restored_values"`
	FindingsByKind   map[string]int64 `json:"findings_by_category"`
	// OfflineBlocked / OfflineUnreachable count decisions made while
	// the gateway was unreachable (backlog F23): fail-closed denials
	// vs retryable outages. Both are backfilled via heartbeat.
	OfflineBlocked     int64 `json:"offline_blocked"`
	OfflineUnreachable int64 `json:"offline_unreachable"`
	// DirReads / DirDenied / DirSummaries count managed file-read
	// decisions (backlog F42): total reads, denials, and
	// summary-only answers. Reported per read through the heartbeat.
	DirReads     int64 `json:"dir_reads"`
	DirDenied    int64 `json:"dir_denied"`
	DirSummaries int64 `json:"dir_summaries"`
	// EgressBlocked counts chat completions refused locally because
	// the configured gateway endpoint is outside the egress
	// allowlist (backlog F45 slice 1).
	EgressBlocked int64 `json:"egress_blocked"`
}

// Status is the GET /status response.
type Status struct {
	Version    string     `json:"version"`
	GatewayURL string     `json:"gateway_url"`
	Listen     string     `json:"listen"`
	DryRun     bool       `json:"dry_run"`
	UptimeSecs int64      `json:"uptime_seconds"`
	Counters   Counters   `json:"counters"`
	Recent     []Decision `json:"recent_decisions,omitempty"`
	// PolicyVersion / PolicySource describe the cached server policy
	// (backlog F23): "local" = the startup word lists, "gateway" =
	// refreshed from the server, "cached" = loaded from disk.
	PolicyVersion    string     `json:"policy_version"`
	PolicySource     string     `json:"policy_source"`
	PolicyRefreshed  *time.Time `json:"policy_refreshed_at,omitempty"`
	HeartbeatEnabled bool       `json:"heartbeat_enabled"`
	LastHeartbeat    *time.Time `json:"last_heartbeat_at,omitempty"`
	// OfflineBuffered is the number of outage decisions waiting to
	// be backfilled through the next heartbeat.
	OfflineBuffered int `json:"offline_buffered"`
	// Tier is the effective agent tier for directory access
	// (backlog F42): the heartbeat response wins, else the local
	// config, else byoa. DirBindings is the number of configured
	// local directory bindings.
	Tier        string `json:"tier"`
	DirBindings int    `json:"dir_bindings"`
	// PendingConfirmations is the last-known number of this
	// token's pending high-risk tool confirmations (backlog F41
	// slice 2), from the most recent poll after a heartbeat tick.
	// Zero before the first poll or when the gateway is silent.
	PendingConfirmations int `json:"pending_confirmations"`
	// EgressChecked / EgressOK / EgressHost are the local egress
	// self-check (backlog F45 slice 1): whether the cached
	// snapshot carries an allowlist, whether the configured
	// gateway URL is on it, and the off-list host when it is not
	// (host only, never credentials).
	EgressChecked bool   `json:"egress_checked"`
	EgressOK      bool   `json:"egress_ok"`
	EgressHost    string `json:"egress_host,omitempty"`
}

const maxRecentDecisions = 50

// offlineEntry is one decision made while the gateway was
// unreachable, buffered for the next heartbeat's backfill (backlog
// F23). Categories only — never matched text or request content.
// The buffer is memory-only: a sidecar restart during an outage
// loses the un-backfilled entries (documented in
// docs/terminal-inventory.md), but the policy cache on disk survives.
type offlineEntry struct {
	Time       time.Time
	Decision   string // offline_blocked | offline_unreachable
	Categories []string
	Level      string
}

// Server is the sidecar daemon: a loopback proxy with local
// detection, redaction and restore.
type Server struct {
	cfg      Config
	det      *guard.Detector
	detMu    sync.RWMutex // guards det across policy refreshes
	client   *http.Client
	shortCli *http.Client // 10s timeout for policy fetch + heartbeat
	mu       sync.Mutex
	started  time.Time
	counters Counters
	recent   []Decision

	// policyMu guards the cached server policy and the heartbeat
	// state (F23). lastToken is the most recent bearer token seen
	// on a proxied request — memory only, never written to disk —
	// and is what heartbeats and policy refreshes authenticate with.
	// tier is the server-authoritative tier from the last heartbeat
	// response (backlog F42); dirs is the folder -> level table from
	// the cached policy snapshot; dirReads buffers file-read
	// decisions for the next heartbeat's backfill.
	policyMu        sync.Mutex
	policy          terminal.PolicySnapshot
	policySource    string // local | gateway | cached
	policyRefreshed time.Time
	lastToken       string
	lastHeartbeat   time.Time
	offline         []offlineEntry
	tier            string
	dirs            []terminal.DirMapping
	dirReads        []terminal.DirReadEvent
	// confirmSeen / confirmPending are the employee confirmation
	// channel (backlog F41 slice 2): the last-known pending count
	// and the ids already logged, so each new pending confirmation
	// is logged exactly once.
	confirmSeen    map[string]struct{}
	confirmPending int
	// egressChecked / egressOK / egressHost are the local egress
	// self-check (backlog F45 slice 1), computed from the cached
	// policy snapshot whenever it is (re)loaded: whether the
	// snapshot carries an allowlist, whether the configured
	// gateway URL is on it, and the off-list host when not.
	egressChecked bool
	egressOK      bool
	egressHost    string
	// dialMu / dialed record every host this process dials
	// (backlog F45 slice 2): the guard's own dials are the
	// ground-truth half of the connection summary — exact
	// hostnames, unlike the OS table's raw IPs. procRoot is
	// the /proc root the OS connection scan reads ("/proc" in
	// production).
	dialMu         sync.Mutex
	dialed         map[string]int64
	procRoot       string
	binaryHash     string
	heartbeatEvery time.Duration // <=0 disables heartbeats
	done           chan struct{}
	stopOnce       sync.Once
}

// policyRefreshInterval is how often a proxied request may trigger a
// background policy refresh (at most once per interval).
const policyRefreshInterval = 5 * time.Minute

// New builds a Server from a validated config.
func New(cfg Config) (*Server, error) {
	if cfg.Listen == "" {
		cfg.Listen = DefaultListen
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	interval := 60 * time.Second
	if cfg.HeartbeatIntervalSecs < 0 {
		interval = 0
	} else if cfg.HeartbeatIntervalSecs > 0 {
		interval = time.Duration(cfg.HeartbeatIntervalSecs) * time.Second
	}
	s := &Server{
		cfg:            cfg,
		det:            guard.NewDetector(cfg.BannedWords, cfg.CustomWords),
		client:         &http.Client{Timeout: 10 * time.Minute},
		shortCli:       &http.Client{Timeout: 10 * time.Second},
		started:        time.Now(),
		procRoot:       "/proc",
		policy:         terminal.NewPolicySnapshot(cfg.BannedWords, cfg.CustomWords, cfg.DryRun, ""),
		policySource:   "local",
		heartbeatEvery: interval,
		done:           make(chan struct{}),
		counters: Counters{
			FindingsByKind: map[string]int64{},
		},
	}
	// The binary hash is the F20 baseline the heartbeat reports:
	// best effort — a sidecar that cannot read its own binary
	// reports an empty hash and the policy judges it accordingly.
	if exe, err := os.Executable(); err == nil {
		if b, err := os.ReadFile(exe); err == nil {
			sum := sha256.Sum256(b)
			s.binaryHash = hex.EncodeToString(sum[:])
		}
	}
	// Both outbound clients share one recording transport
	// (backlog F45 slice 2): every host this process dials is
	// counted for the connection summary. Cloned from the
	// default transport, so proxy and TLS settings stay stock.
	tr := s.dialTransport()
	s.client.Transport = tr
	s.shortCli.Transport = tr
	return s, nil
}

// dialTransport clones the default transport and records every
// host this process dials. The recording happens before the
// dial, so a refused or unreachable host still counts as
// dialled — the summary reports intent, not success.
func (s *Server) dialTransport() *http.Transport {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	orig := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		s.recordDial(addr)
		return orig(ctx, network, addr)
	}
	return tr
}

// recordDial counts one dial to host (port stripped, normalized
// through the same funnel the allowlist matcher uses, so a host
// written two ways can never dodge the summary).
func (s *Server) recordDial(addr string) {
	host, err := egress.NormalizeHost(addr)
	if err != nil {
		return
	}
	s.dialMu.Lock()
	if s.dialed == nil {
		s.dialed = map[string]int64{}
	}
	s.dialed[host]++
	s.dialMu.Unlock()
}

// dialedSnapshot copies the guard's dialled hosts since the last
// successful heartbeat, as source "guard" summaries. The buffer
// is cleared only on a successful heartbeat (see sendHeartbeat),
// so a failed heartbeat retries the same summaries instead of
// dropping them — the dirReads pattern.
func (s *Server) dialedSnapshot() []egress.ConnectionSummary {
	s.dialMu.Lock()
	defer s.dialMu.Unlock()
	if len(s.dialed) == 0 {
		return nil
	}
	out := make([]egress.ConnectionSummary, 0, len(s.dialed))
	for host, hits := range s.dialed {
		out = append(out, egress.ConnectionSummary{Endpoint: host, Hits: int(hits), Source: egress.SourceGuard})
	}
	return out
}

// agentProcessSet is the lowercase basename set of known agent
// processes (backlog F43 signatures): the OS connection scan
// only attributes connections to these, so other software's
// traffic never enters a heartbeat.
func agentProcessSet() map[string]bool {
	out := map[string]bool{}
	for _, sig := range shadow.DefaultSignatures() {
		for _, p := range sig.ProcessNames {
			out[strings.ToLower(p)] = true
		}
	}
	return out
}

// egressConnectionsSnapshot merges the guard's own dials with the
// OS-observed agent connections for the next heartbeat (backlog
// F45 slice 2). The OS scan is Linux-only and best-effort: on
// other platforms, or when the table cannot be read, only the
// guard's dials are reported.
func (s *Server) egressConnectionsSnapshot() []egress.ConnectionSummary {
	conns := s.dialedSnapshot()
	conns = append(conns, egress.ScanOSConnections(s.procRoot, os.Getpid(), agentProcessSet())...)
	return egress.NormalizeConnections(conns)
}

// StartBackground loads the cached policy (if any) and starts the
// heartbeat loop. It is a no-op for the ticker when heartbeats are
// disabled; the policy cache still loads.
func (s *Server) StartBackground() {
	s.loadPolicyCache()
	if s.heartbeatEvery <= 0 {
		return
	}
	go func() {
		_ = s.sendHeartbeat() // best effort: usually no token yet
		t := time.NewTicker(s.heartbeatEvery)
		defer t.Stop()
		for {
			select {
			case <-s.done:
				return
			case <-t.C:
				_ = s.sendHeartbeat()
				// Employee confirmation channel (backlog F41
				// slice 2): notice newly-seen pending calls
				// once per heartbeat tick, same interval.
				s.checkConfirmations()
			}
		}
	}()
}

// Stop ends the background heartbeat loop.
func (s *Server) Stop() {
	s.stopOnce.Do(func() { close(s.done) })
}

// ConfigDetails reports the sidecar's own baseline config values
// (backlog F40 slice 2): only the keys the platform's baseline
// constrains (see attest.KnownConfigKeys), never a full config
// dump. audit_enabled is whether heartbeats are on — the sidecar
// audits by reporting, so a disabled heartbeat is a disabled
// audit; model_endpoint is the gateway URL, the only egress this
// daemon ever dials; im_remote_enabled is false — ag-guard opens
// no IM remote channel.
func (s *Server) ConfigDetails() map[string]string {
	audit := "true"
	if s.heartbeatEvery <= 0 {
		audit = "false"
	}
	return map[string]string{
		"audit_enabled":     audit,
		"model_endpoint":    s.cfg.GatewayURL,
		"im_remote_enabled": "false",
	}
}

// ConfigHash is the SHA-256 of the sidecar's effective configuration
// (gateway URL + enforced word lists + dry-run + agent type +
// plugins + agent tier + directory bindings), the value heartbeats
// report as config_hash so the F14 policy can pin it. It changes
// when a policy refresh lands.
func (s *Server) ConfigHash() string {
	s.policyMu.Lock()
	snap := s.policy
	s.policyMu.Unlock()
	// DryRun is the sidecar's own rollout flag (from its local
	// config), not the gateway's: a policy refresh never flips
	// local enforcement on or off, so the hash uses cfg.DryRun.
	canonical, _ := json.Marshal(struct {
		GatewayURL  string           `json:"gateway_url"`
		BannedWords []string         `json:"banned_words"`
		CustomWords []string         `json:"custom_words"`
		DryRun      bool             `json:"dry_run"`
		AgentType   string           `json:"agent_type"`
		Plugins     []string         `json:"plugins"`
		AgentTier   string           `json:"agent_tier"`
		Directories []dirpol.Binding `json:"directories"`
		Egress      []egress.Entry   `json:"egress"`
	}{s.cfg.GatewayURL, snap.BannedWords, snap.CustomWords, s.cfg.DryRun, s.cfg.AgentType, s.cfg.Plugins, s.cfg.AgentTier, s.cfg.Directories, snap.Egress})
	sum := sha256.Sum256(canonical)
	return hex.EncodeToString(sum[:])
}

// loadPolicyCache applies the on-disk policy snapshot, if it exists
// and verifies. A missing, corrupt or tampered cache is ignored:
// the sidecar keeps enforcing its startup word lists.
func (s *Server) loadPolicyCache() {
	if s.cfg.PolicyCachePath == "" {
		return
	}
	b, err := os.ReadFile(s.cfg.PolicyCachePath)
	if err != nil {
		return
	}
	var snap terminal.PolicySnapshot
	if err := json.Unmarshal(b, &snap); err != nil || !snap.Verify() {
		return
	}
	s.detMu.Lock()
	s.det = guard.NewDetector(snap.BannedWords, snap.CustomWords)
	s.detMu.Unlock()
	s.policyMu.Lock()
	s.policy = snap
	s.policySource = "cached"
	s.dirs = append([]terminal.DirMapping(nil), snap.Directories...)
	if fi, err := os.Stat(s.cfg.PolicyCachePath); err == nil {
		s.policyRefreshed = fi.ModTime()
	}
	s.evaluateEgressLocked()
	s.policyMu.Unlock()
}

// evaluateEgressLocked recomputes the local egress self-check from
// the cached snapshot (backlog F45 slice 1). Call with policyMu
// held. A snapshot from a server that predates F45 — or a disabled
// policy — leaves the check off (not failed): the sidecar enforces
// nothing and reports nothing, and the server still judges the
// heartbeat's model endpoint. The tier is the server-authoritative
// one when known, else the local config, else byoa (fail-closed,
// same ladder as effectiveTier).
func (s *Server) evaluateEgressLocked() {
	if !s.policy.EgressEnabled {
		s.egressChecked = false
		s.egressOK = false
		s.egressHost = ""
		return
	}
	tier := s.tier
	if tier != "managed" && tier != "byoa" {
		tier = s.cfg.AgentTier
		if tier != "managed" && tier != "byoa" {
			tier = "byoa"
		}
	}
	host, allowed, judged := egress.EvaluateEndpoint(s.policy.Egress, s.cfg.GatewayURL, tier)
	s.egressChecked = judged
	s.egressOK = allowed
	s.egressHost = host
}

// egressBlocked reports whether the local egress self-check is
// currently refusing forwards (backlog F45 slice 1), with the
// off-list host when it is.
func (s *Server) egressBlocked() (bool, string) {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	return s.egressChecked && !s.egressOK, s.egressHost
}

// egressReport is the heartbeat's egress self-check: nil when the
// check is off (old server or disabled policy), so the server
// judges from the model endpoint alone.
func (s *Server) egressReport() *terminal.EgressReport {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if !s.egressChecked {
		return nil
	}
	return &terminal.EgressReport{Allowed: s.egressOK, Host: s.egressHost}
}

// savePolicyCache persists the current snapshot atomically (0600).
// Failures are ignored: the cache is an optimisation, and a failed
// write must not take down the proxy.
func (s *Server) savePolicyCache() {
	if s.cfg.PolicyCachePath == "" {
		return
	}
	s.policyMu.Lock()
	snap := s.policy
	s.policyMu.Unlock()
	b, err := json.Marshal(snap)
	if err != nil {
		return
	}
	dir := filepath.Dir(s.cfg.PolicyCachePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	tmp := s.cfg.PolicyCachePath + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return
	}
	_ = os.Rename(tmp, s.cfg.PolicyCachePath)
}

// refreshPolicy fetches the current server policy and, on success,
// swaps in the new detector and persists the cache. A failure keeps
// the current policy: the cached snapshot is the offline policy.
// The server's dry-run flag is NOT adopted: dry-run is the
// endpoint operator's rollout choice, and a refresh must never
// silently flip local enforcement on or off.
func (s *Server) refreshPolicy(token string) {
	req, err := http.NewRequest(http.MethodGet,
		strings.TrimSuffix(s.cfg.GatewayURL, "/")+"/api/sidecar/policy", nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.shortCli.Do(req)
	if err != nil {
		return
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}
	var snap terminal.PolicySnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&snap); err != nil || !snap.Verify() {
		return
	}
	s.detMu.Lock()
	s.det = guard.NewDetector(snap.BannedWords, snap.CustomWords)
	s.detMu.Unlock()
	s.policyMu.Lock()
	s.policy = snap
	s.dirs = append([]terminal.DirMapping(nil), snap.Directories...)
	s.evaluateEgressLocked()
	s.policyMu.Unlock()
	// The cache is persisted BEFORE the source flips to "gateway":
	// a reader that sees "gateway" must be able to rely on the
	// cache file already existing (TestPolicyCacheSurvivesRestart
	// waits on the source, then stats the file — flipping first
	// raced the write under load).
	s.savePolicyCache()
	s.policyMu.Lock()
	s.policySource = "gateway"
	s.policyRefreshed = time.Now()
	s.policyMu.Unlock()
}

// maybeRefreshPolicy triggers a background refresh at most once per
// policyRefreshInterval. The token is the request's own bearer
// token: the sidecar never stores a credential of its own, it
// borrows the one the agent already presented.
func (s *Server) maybeRefreshPolicy(token string) {
	if token == "" {
		return
	}
	s.policyMu.Lock()
	stale := time.Since(s.policyRefreshed) >= policyRefreshInterval
	if stale {
		s.lastToken = token
	}
	s.policyMu.Unlock()
	if stale {
		go s.refreshPolicy(token)
	}
}

// offlineSummary builds the heartbeat backfill from the buffered
// outage decisions (counts and categories only).
func (s *Server) offlineSummary() *terminal.OfflineSummary {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if len(s.offline) == 0 {
		return nil
	}
	sum := &terminal.OfflineSummary{
		Events:      len(s.offline),
		WindowStart: s.offline[0].Time,
		WindowEnd:   s.offline[len(s.offline)-1].Time,
		ByCategory:  map[string]int64{},
	}
	for _, e := range s.offline {
		switch e.Decision {
		case "offline_blocked":
			sum.Blocked++
		case "offline_unreachable":
			sum.Unreachable++
		}
		for _, c := range e.Categories {
			sum.ByCategory[c]++
		}
	}
	return sum
}

// sendHeartbeat posts one terminal heartbeat (backlog F23). It uses
// the most recent bearer token seen on a proxied request; with no
// token yet there is nothing to authenticate as, so it waits. On
// success the offline buffer is cleared: the outage has been
// backfilled.
func (s *Server) sendHeartbeat() error {
	s.policyMu.Lock()
	token := s.lastToken
	s.policyMu.Unlock()
	if token == "" {
		return fmt.Errorf("no token seen yet")
	}
	agentType := s.cfg.AgentType
	if agentType == "" {
		agentType = "other"
	}
	// F43 slice 1: the heartbeat carries this machine's shadow-AI
	// scan (known agents found by install/state traces and running
	// processes). The scan is best-effort — a failed process list
	// still leaves install evidence — and it never fails the
	// heartbeat: a scan that cannot run reports nothing.
	home, _ := os.UserHomeDir()
	procs, _ := shadow.ListProcesses()
	hb := terminal.Heartbeat{
		AgentType:    agentType,
		Version:      Version,
		ConfigHash:   s.ConfigHash(),
		BinaryHash:   s.binaryHash,
		Plugins:      s.cfg.Plugins,
		Config:       s.ConfigDetails(),
		GuardApplied: true,
		OS:           runtime.GOOS,
		Offline:      s.offlineSummary(),
		DirReads:     s.dirReadsSnapshot(),
		Shadow:       shadow.Scan(shadow.OSFilesystem(), home, runtime.GOOS, procs, shadow.DefaultSignatures()),
		Egress:       s.egressReport(),
		// F45 slice 2: the connection summary — hosts this
		// process dialled plus OS-observed agent connections.
		// Host/IP and owning process only, never content.
		EgressConnections: s.egressConnectionsSnapshot(),
	}
	body, err := json.Marshal(hb)
	if err != nil {
		return err
	}
	req, err := http.NewRequest(http.MethodPost,
		strings.TrimSuffix(s.cfg.GatewayURL, "/")+"/api/terminals/heartbeat",
		bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.shortCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return fmt.Errorf("heartbeat: gateway returned %d", resp.StatusCode)
	}
	// The response carries the server-authoritative tier (backlog
	// F42): the heartbeat is where the sidecar learns whether its
	// token is still managed or has been downgraded, so directory
	// decisions follow the server even if the local config is
	// stale. A missing or unknown tier leaves the cached value.
	var hbResp struct {
		Tier string `json:"tier"`
	}
	_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&hbResp)
	s.policyMu.Lock()
	s.offline = nil
	s.dirReads = nil
	s.lastHeartbeat = time.Now()
	if hbResp.Tier == "managed" || hbResp.Tier == "byoa" {
		s.tier = hbResp.Tier
	}
	s.policyMu.Unlock()
	// F45 slice 2: the dialled-hosts buffer clears only on a
	// successful heartbeat, so a failed heartbeat retries the
	// same summaries instead of dropping them.
	s.dialMu.Lock()
	s.dialed = nil
	s.dialMu.Unlock()
	return nil
}

// dirReadsSnapshot copies the buffered file-read decisions for the
// next heartbeat. The buffer is cleared only on a successful
// heartbeat (see sendHeartbeat), so a failed heartbeat retries the
// same decisions instead of dropping them.
func (s *Server) dirReadsSnapshot() []terminal.DirReadEvent {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if len(s.dirReads) == 0 {
		return nil
	}
	return append([]terminal.DirReadEvent(nil), s.dirReads...)
}

// effectiveTier is the tier directory decisions use: the heartbeat
// response wins, else the local config, else byoa (fail-closed).
func (s *Server) effectiveTier() string {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	if s.tier == "managed" || s.tier == "byoa" {
		return s.tier
	}
	if s.cfg.AgentTier == "managed" || s.cfg.AgentTier == "byoa" {
		return s.cfg.AgentTier
	}
	return "byoa"
}

// levelMap is the folder name -> data level table from the cached
// policy snapshot (backlog F42). Unknown level strings are skipped:
// a corrupt snapshot entry must not become an enforced level.
func (s *Server) levelMap() map[string]store.DataLevel {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	m := make(map[string]store.DataLevel, len(s.dirs))
	for _, d := range s.dirs {
		if lvl, ok := store.ParseDataLevel(d.Level); ok {
			m[d.Name] = lvl
		}
	}
	return m
}

// Handler returns the daemon's HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "version": SidecarHeader})
	})
	mux.HandleFunc("GET /status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, s.Status())
	})
	mux.HandleFunc("GET /v1/models", s.handleModels)
	mux.HandleFunc("POST /v1/chat/completions", s.handleChatCompletions)
	mux.HandleFunc("POST /v1/files/read", s.handleFileRead)
	// Employee confirmation channel (backlog F41 slice 2).
	mux.HandleFunc("GET /confirmations", s.handleConfirmationsPage)
	mux.HandleFunc("POST /confirmations/{id}/approve", s.handleConfirmationDecision("approve"))
	mux.HandleFunc("POST /confirmations/{id}/deny", s.handleConfirmationDecision("deny"))
	return mux
}

// maxDirReadBytes caps a managed file read (backlog F42, slice 1):
// the proxy is for documents an agent works with, not bulk export.
// A larger file is refused outright rather than truncated silently.
const maxDirReadBytes = 1 << 20

// handleFileRead is the managed file-read proxy (backlog F42):
// POST /v1/files/read {"path": "..."} enforces the directory x
// tier policy. Allow returns the raw file (text files as-is;
// .docx/.pdf as F18-extracted text, flagged "extracted", 1 MiB
// cap on what the agent receives); summary returns an extractive
// summary with PII desensitized, and for .md/.docx/.pdf a section
// + page citation for the excerpt; deny refuses. Banned words
// block even an allowed read — registration never exempts content
// from DLP. Every decision is recorded locally and reported
// through the next heartbeat, so reads are audited server-side
// without the file name or content ever leaving the machine.
//
// The endpoint is loopback-only (the daemon binds 127.0.0.1), so
// the caller is a local process; the tier is the terminal's tier
// (heartbeat response, else local config), not something the
// caller asserts. A bearer token, when presented, is borrowed to
// keep the policy snapshot fresh, exactly like the chat path.
func (s *Server) handleFileRead(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&in); err != nil || in.Path == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "path is required")
		return
	}
	if token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); token != "" {
		s.noteToken(token)
		s.maybeRefreshPolicy(token)
	}
	resolved, err := dirpol.Resolve(in.Path)
	if err != nil {
		if os.IsNotExist(err) {
			writeErr(w, http.StatusNotFound, "dir_read_not_found", "file not found")
		} else {
			writeErr(w, http.StatusBadRequest, "bad_request", "invalid path")
		}
		return
	}
	oc := dirpol.Evaluate(resolved, store.Tier(s.effectiveTier()), s.cfg.Directories, s.levelMap())
	// The audit unit is the directory, never the file name: the
	// bound local directory for registered reads, the parent
	// directory for unregistered ones.
	auditDir := filepath.Dir(resolved)
	if b := dirpol.LookupBinding(resolved, s.cfg.Directories); b != nil {
		auditDir = filepath.Clean(b.Path)
	}
	if oc.Decision == dirpol.DecisionDeny {
		s.recordDir(oc, auditDir)
		writeErr(w, http.StatusForbidden, "dir_read_denied",
			"directory access denied for this agent tier ("+oc.Reason+")")
		return
	}
	info, err := os.Stat(resolved)
	if err != nil {
		writeErr(w, http.StatusNotFound, "dir_read_not_found", "file not found")
		return
	}
	if info.IsDir() {
		writeErr(w, http.StatusBadRequest, "bad_request", "path is a directory")
		return
	}
	if info.Size() > maxDirReadBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "dir_read_too_large", "file exceeds the 1 MiB managed-read cap")
		return
	}
	data, err := os.ReadFile(resolved)
	if err != nil {
		writeErr(w, http.StatusNotFound, "dir_read_not_found", "file not found")
		return
	}
	ext := strings.ToLower(filepath.Ext(resolved))
	// Format-aware extraction (backlog F42, slice 2): the F18
	// extractors turn .docx/.pdf bytes into readable text, and
	// give .md/.docx/.pdf summaries a section + page citation.
	// Text files keep their raw bytes; .xlsx and other binaries
	// stay unreadable through this path. A .md file whose
	// extraction fails is still readable as raw text — only the
	// citation is lost — while a binary that cannot be extracted
	// stays unreadable.
	var text string
	var refSection string
	var refPage int
	extracted := false
	needExtract := ext == ".docx" || ext == ".pdf" ||
		(ext == ".md" && oc.Decision == dirpol.DecisionSummary)
	if needExtract {
		t, sec, pg, err := folderkb.Extract(resolved, data)
		if err != nil {
			if ext == ".md" && utf8.Valid(data) {
				text = string(data)
			} else {
				writeErr(w, http.StatusUnsupportedMediaType, "dir_read_not_text", "only UTF-8 text files are readable through the managed path")
				return
			}
		} else {
			text, refSection, refPage, extracted = t, sec, pg, true
		}
	} else if !utf8.Valid(data) {
		writeErr(w, http.StatusUnsupportedMediaType, "dir_read_not_text", "only UTF-8 text files are readable through the managed path")
		return
	} else {
		text = string(data)
	}
	// Extracted text can expand past the raw-byte cap (zip
	// compression): the same 1 MiB ceiling applies to what the
	// agent actually receives — refused outright, never silently
	// truncated.
	if extracted && len(text) > maxDirReadBytes {
		writeErr(w, http.StatusRequestEntityTooLarge, "dir_read_too_large", "file exceeds the 1 MiB managed-read cap")
		return
	}
	findings := s.detector().Scan(text)
	for _, f := range findings {
		if f.Category == guard.CatBanned {
			denied := dirpol.Outcome{Decision: dirpol.DecisionDeny, Level: oc.Level,
				Registered: oc.Registered, Folder: oc.Folder, Reason: "banned_content"}
			s.recordDir(denied, auditDir)
			writeErr(w, http.StatusForbidden, "dir_read_blocked",
				"file blocked by local privacy policy (banned content)")
			return
		}
	}
	s.recordDir(oc, auditDir)
	if oc.Decision == dirpol.DecisionSummary {
		summary := dirpol.Summary(text, 0)
		// The summary is a derived text the agent will likely
		// forward, so PII/custom findings in it are desensitized
		// (placeholders, no restore — the agent never sees the
		// raw values through this path). A format-aware summary
		// carries the section + page it opens in, so the agent
		// can cite the excerpt (file + section + page).
		sumFindings := s.detector().Scan(summary)
		if len(sumFindings) > 0 {
			red := guard.NewRedactor()
			summary = red.Redact(summary, sumFindings)
		}
		resp := map[string]any{
			"path": in.Path, "decision": "summary", "level": oc.Level.String(),
			"registered": oc.Registered, "folder": oc.Folder, "summary": summary}
		if extracted {
			resp["ref"] = map[string]any{"section": refSection, "page": refPage}
		}
		writeJSON(w, http.StatusOK, resp)
		return
	}
	resp := map[string]any{
		"path": in.Path, "decision": "allow", "level": oc.Level.String(),
		"registered": oc.Registered, "folder": oc.Folder, "content": text}
	if extracted {
		// The agent received extracted text, not raw bytes.
		resp["extracted"] = true
	}
	writeJSON(w, http.StatusOK, resp)
}

// recordDir records one managed file-read decision: local counters
// and the recent-decisions list (categories only — the reason code
// is the only detail kept), plus the heartbeat backfill buffer.
// The buffer holds at most 100 decisions; older ones are dropped
// first, so a long gateway outage cannot grow it without bound.
func (s *Server) recordDir(oc dirpol.Outcome, auditDir string) {
	s.mu.Lock()
	s.counters.DirReads++
	switch oc.Decision {
	case dirpol.DecisionDeny:
		s.counters.DirDenied++
	case dirpol.DecisionSummary:
		s.counters.DirSummaries++
	}
	d := Decision{Time: time.Now(), Decision: "dir_" + string(oc.Decision),
		DataLevel: oc.Level.String(), Categories: []string{"dir:" + oc.Reason}}
	s.recent = append([]Decision{d}, s.recent...)
	if len(s.recent) > maxRecentDecisions {
		s.recent = s.recent[:maxRecentDecisions]
	}
	s.mu.Unlock()
	s.policyMu.Lock()
	s.dirReads = append(s.dirReads, terminal.DirReadEvent{
		Dir: auditDir, Level: oc.Level.String(), Decision: string(oc.Decision),
		Registered: oc.Registered, At: time.Now()})
	if len(s.dirReads) > 100 {
		s.dirReads = s.dirReads[len(s.dirReads)-100:]
	}
	s.policyMu.Unlock()
}

// Status snapshots the daemon state. No mapping, token or matched
// text is ever included.
func (s *Server) Status() Status {
	s.policyMu.Lock()
	policyVersion := s.policy.Version
	policySource := s.policySource
	policyRefreshed := s.policyRefreshed
	lastHeartbeat := s.lastHeartbeat
	offlineBuffered := len(s.offline)
	heartbeatEnabled := s.heartbeatEvery > 0
	// Effective tier, inlined here because effectiveTier() takes
	// policyMu and this block already holds it.
	tier := s.tier
	if tier != "managed" && tier != "byoa" {
		tier = s.cfg.AgentTier
		if tier != "managed" && tier != "byoa" {
			tier = "byoa"
		}
	}
	dirBindings := len(s.cfg.Directories)
	confirmPending := s.confirmPending
	egressChecked := s.egressChecked
	egressOK := s.egressOK
	egressHost := s.egressHost
	s.policyMu.Unlock()

	s.mu.Lock()
	defer s.mu.Unlock()
	kinds := make(map[string]int64, len(s.counters.FindingsByKind))
	for k, v := range s.counters.FindingsByKind {
		kinds[k] = v
	}
	recent := make([]Decision, len(s.recent))
	copy(recent, s.recent)
	st := Status{
		Version:    SidecarHeader,
		GatewayURL: s.cfg.GatewayURL,
		Listen:     s.cfg.Listen,
		DryRun:     s.cfg.DryRun,
		UptimeSecs: int64(time.Since(s.started).Seconds()),
		Counters: Counters{
			Requests:           s.counters.Requests,
			Forwarded:          s.counters.Forwarded,
			BlockedLocal:       s.counters.BlockedLocal,
			RedactedRequests:   s.counters.RedactedRequests,
			RestoredValues:     s.counters.RestoredValues,
			FindingsByKind:     kinds,
			OfflineBlocked:     s.counters.OfflineBlocked,
			OfflineUnreachable: s.counters.OfflineUnreachable,
			DirReads:           s.counters.DirReads,
			DirDenied:          s.counters.DirDenied,
			DirSummaries:       s.counters.DirSummaries,
			EgressBlocked:      s.counters.EgressBlocked,
		},
		Recent:               recent,
		PolicyVersion:        policyVersion,
		PolicySource:         policySource,
		HeartbeatEnabled:     heartbeatEnabled,
		OfflineBuffered:      offlineBuffered,
		Tier:                 tier,
		DirBindings:          dirBindings,
		PendingConfirmations: confirmPending,
		EgressChecked:        egressChecked,
		EgressOK:             egressOK,
		EgressHost:           egressHost,
	}
	if !policyRefreshed.IsZero() {
		t := policyRefreshed
		st.PolicyRefreshed = &t
	}
	if !lastHeartbeat.IsZero() {
		t := lastHeartbeat
		st.LastHeartbeat = &t
	}
	return st
}

// detector returns the current detector. Policy refreshes swap it
// under detMu; readers take the read lock.
func (s *Server) detector() *guard.Detector {
	s.detMu.RLock()
	defer s.detMu.RUnlock()
	return s.det
}

// policyAllowsOffline reports whether the cached policy lets a
// request at this level be treated as a retryable outage while the
// gateway is down (backlog F23 fail-closed rule).
func (s *Server) policyAllowsOffline(level store.DataLevel) bool {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	return s.policy.AllowsOffline(level.String())
}

// noteToken remembers the most recent bearer token for heartbeats
// and policy refreshes. Memory only, never written to disk.
func (s *Server) noteToken(token string) {
	if token == "" {
		return
	}
	s.policyMu.Lock()
	s.lastToken = token
	s.policyMu.Unlock()
}

// ---- employee confirmation channel (backlog F41, slice 2) ----
//
// A managed agent's high-risk call can suspend for a human
// decision. The employee is that human: the loopback page lists
// this token's pending confirmations, and the daemon logs each
// newly-seen one after every heartbeat tick so the employee
// notices it. Decisions go through the gateway's /mine endpoints
// with the agent token, so an employee can only decide their own
// agent's calls. The page never shows call arguments or their
// fingerprint — the employee deciding their own call knows what
// they asked the agent to do; the gateway's /mine view carries the
// fingerprint only for the admin queue.

// mineConfirmation is one pending confirmation from the gateway's
// GET /api/tool-confirmations/mine response.
type mineConfirmation struct {
	ID        string `json:"id"`
	Tool      string `json:"tool"`
	Actor     string `json:"actor"`
	Risk      string `json:"risk"`
	Status    string `json:"status"`
	ExpiresAt string `json:"expires_at"`
}

// fetchMineConfirmations asks the gateway for this token's pending
// confirmations. ok=false means "unknown" (no token yet, or the
// gateway did not answer): callers must leave the last-known state
// alone rather than report zero.
func (s *Server) fetchMineConfirmations() ([]mineConfirmation, bool) {
	s.policyMu.Lock()
	token := s.lastToken
	s.policyMu.Unlock()
	if token == "" {
		return nil, false
	}
	req, err := http.NewRequest(http.MethodGet,
		strings.TrimSuffix(s.cfg.GatewayURL, "/")+"/api/tool-confirmations/mine", nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := s.shortCli.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		return nil, false
	}
	var out struct {
		Confirmations []mineConfirmation `json:"confirmations"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, false
	}
	if out.Confirmations == nil {
		out.Confirmations = []mineConfirmation{}
	}
	return out.Confirmations, true
}

// checkConfirmations polls the gateway and logs each newly-seen
// pending confirmation once. Best effort: a silent gateway leaves
// the last-known count untouched.
func (s *Server) checkConfirmations() {
	recs, ok := s.fetchMineConfirmations()
	if !ok {
		return
	}
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	seen := make(map[string]struct{}, len(recs))
	for _, rec := range recs {
		seen[rec.ID] = struct{}{}
		if _, known := s.confirmSeen[rec.ID]; !known {
			log.Printf("pending tool confirmation %s: %s (%s) by %s — approve or deny at http://%s/confirmations",
				rec.ID, rec.Tool, rec.Risk, rec.Actor, s.cfg.Listen)
		}
	}
	s.confirmSeen = seen
	s.confirmPending = len(recs)
}

// handleConfirmationsPage renders the loopback confirmation page:
// this token's pending calls, each with Approve / Deny buttons.
// The page refreshes itself every 15 seconds — entries live at
// most 5 minutes, so a stale view would offer dead decisions.
func (s *Server) handleConfirmationsPage(w http.ResponseWriter, r *http.Request) {
	s.policyMu.Lock()
	hasToken := s.lastToken != ""
	s.policyMu.Unlock()
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	var b strings.Builder
	b.WriteString(`<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">` +
		`<meta name="viewport" content="width=device-width, initial-scale=1">` +
		`<meta http-equiv="refresh" content="15"><title>待确认的高危调用 — AgentGate</title>` +
		`<style>body{font-family:system-ui,sans-serif;max-width:720px;margin:32px auto;padding:0 16px;color:#0f172a}` +
		`table{border-collapse:collapse;width:100%}th,td{border:1px solid #cbd5e1;padding:8px;text-align:left;font-size:14px}` +
		`th{background:#f1f5f9}button{padding:6px 14px;margin-right:6px;cursor:pointer}` +
		`.danger{background:#fee2e2;border:1px solid #fca5a5}.muted{color:#64748b}</style></head><body>`)
	b.WriteString("<h1>待确认的高危调用</h1>")
	b.WriteString(`<p class="muted">你的 Agent 发起的高危工具调用（写入 / 对外发送 / 执行命令）须有人确认后才执行。` +
		`一次批准只放行这一次调用；5 分钟内无人决定即过期。页面每 15 秒自动刷新。</p>`)
	if !hasToken {
		b.WriteString(`<p><strong>尚未收到 Agent 令牌。</strong>先让你的 Agent 经 ag-guard 发一次模型请求，` +
			`本页才能列出属于它的待确认调用。</p>`)
	} else if recs, ok := s.fetchMineConfirmations(); !ok {
		b.WriteString(`<p><strong>网关暂不可达。</strong>待确认列表未能刷新，稍后再试；` +
			`网关断网期间高危调用按缓存策略 fail-closed，不会静默放行。</p>`)
	} else if len(recs) == 0 {
		b.WriteString(`<p>当前没有待确认的调用。</p>`)
	} else {
		b.WriteString(`<table><thead><tr><th>工具</th><th>风险</th><th>调用方</th><th>过期时间</th><th>决定</th></tr></thead><tbody>`)
		for _, rec := range recs {
			b.WriteString("<tr><td>" + html.EscapeString(rec.Tool) + "</td><td>" +
				html.EscapeString(rec.Risk) + "</td><td>" + html.EscapeString(rec.Actor) +
				"</td><td>" + html.EscapeString(rec.ExpiresAt) + "</td><td>" +
				`<form method="post" action="/confirmations/` + html.EscapeString(rec.ID) +
				`/approve" style="display:inline"><button type="submit">批准</button></form>` +
				`<form method="post" action="/confirmations/` + html.EscapeString(rec.ID) +
				`/deny" style="display:inline"><button type="submit" class="danger">拒绝</button></form>` +
				"</td></tr>")
		}
		b.WriteString("</tbody></table>")
	}
	b.WriteString(`<p class="muted">本页只在本机可访问（127.0.0.1）。批准后 Agent 须用原参数重发该调用才会执行一次；` +
		`拒绝或过期后重发一律拒绝。</p></body></html>`)
	_, _ = w.Write([]byte(b.String()))
}

// handleConfirmationDecision proxies one employee decision to the
// gateway's /mine endpoint with the agent token, then returns to
// the list. A gateway error is shown on a small error page instead
// of a silent redirect, so a failed decision is never mistaken
// for an accepted one.
func (s *Server) handleConfirmationDecision(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id := r.PathValue("id")
		s.policyMu.Lock()
		token := s.lastToken
		s.policyMu.Unlock()
		if token == "" {
			s.confirmationErrorPage(w, "尚未收到 Agent 令牌，无法提交决定。")
			return
		}
		req, err := http.NewRequest(http.MethodPost,
			strings.TrimSuffix(s.cfg.GatewayURL, "/")+"/api/tool-confirmations/mine/"+id+"/"+action,
			strings.NewReader("{}"))
		if err != nil {
			s.confirmationErrorPage(w, "无法构造决定请求。")
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := s.shortCli.Do(req)
		if err != nil {
			s.confirmationErrorPage(w, "网关不可达，决定未提交。")
			return
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		if resp.StatusCode != http.StatusOK {
			s.confirmationErrorPage(w, fmt.Sprintf("网关拒绝了该决定（HTTP %d）：该调用可能已过期或已被处理。", resp.StatusCode))
			return
		}
		http.Redirect(w, r, "/confirmations", http.StatusSeeOther)
	}
}

func (s *Server) confirmationErrorPage(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusBadGateway)
	_, _ = fmt.Fprintf(w, `<!DOCTYPE html><html lang="zh-CN"><head><meta charset="utf-8">`+
		`<title>决定未提交 — AgentGate</title></head><body>`+
		`<h1>决定未提交</h1><p>%s</p>`+
		`<p><a href="/confirmations">返回待确认列表</a></p></body></html>`,
		html.EscapeString(msg))
}

// findingCategories lists the distinct "category:kind" pairs of a
// scan, sorted — the only finding detail any counter or decision
// ever carries.
func findingCategories(findings []guard.Finding) []string {
	kinds := map[string]bool{}
	for _, f := range findings {
		kinds[string(f.Category)+":"+f.Kind] = true
	}
	var cats []string
	for k := range kinds {
		cats = append(cats, k)
	}
	sort.Strings(cats)
	return cats
}

func (s *Server) record(d Decision, findings []guard.Finding, redacted int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.counters.Requests++
	for _, k := range findingCategories(findings) {
		s.counters.FindingsByKind[k]++
	}
	d.Categories = findingCategories(findings)
	s.recent = append([]Decision{d}, s.recent...)
	if len(s.recent) > maxRecentDecisions {
		s.recent = s.recent[:maxRecentDecisions]
	}
	if redacted > 0 {
		s.counters.RedactedRequests++
		s.counters.RestoredValues += int64(redacted)
	}
	switch d.Decision {
	case "block":
		s.counters.BlockedLocal++
	case "allow", "redact", "dry_run":
		s.counters.Forwarded++
	case "offline_blocked":
		s.counters.OfflineBlocked++
	case "offline_unreachable":
		s.counters.OfflineUnreachable++
	}
}

// recordOffline records a decision made while the gateway was
// unreachable and buffers it for the next heartbeat's backfill
// (backlog F23). The decision is counted exactly once, like any
// other local decision.
func (s *Server) recordOffline(d Decision, findings []guard.Finding, level store.DataLevel) {
	s.policyMu.Lock()
	s.offline = append(s.offline, offlineEntry{
		Time:       d.Time,
		Decision:   d.Decision,
		Categories: findingCategories(findings),
		Level:      level.String(),
	})
	s.policyMu.Unlock()
	s.record(d, findings, 0)
}

// handleModels passes the model list through to the gateway
// unchanged (same Authorization header the agent sent).
func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	up, err := http.NewRequestWithContext(r.Context(), http.MethodGet,
		strings.TrimSuffix(s.cfg.GatewayURL, "/")+"/v1/models", nil)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "bad_gateway", "cannot build upstream request")
		return
	}
	if auth := r.Header.Get("Authorization"); auth != "" {
		up.Header.Set("Authorization", auth)
	}
	resp, err := s.client.Do(up)
	if err != nil {
		writeErr(w, http.StatusBadGateway, "upstream_unavailable", "enterprise gateway unreachable")
		return
	}
	defer resp.Body.Close()
	w.Header().Set("Content-Type", resp.Header.Get("Content-Type"))
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, io.LimitReader(resp.Body, 1<<20))
}

// handleChatCompletions is the protection pipeline at the endpoint:
// scan -> local block on banned words -> redact -> forward to the
// gateway -> restore placeholders in the response.
func (s *Server) handleChatCompletions(w http.ResponseWriter, r *http.Request) {
	// F45 slice 1: the configured gateway endpoint must be on the
	// egress allowlist. When it is not, nothing is forwarded — the
	// request never leaves the machine — and the refusal is counted
	// on /status and reported through the next heartbeat. Dry-run
	// does not exempt it: dry-run is about content enforcement,
	// not about where traffic goes.
	if blocked, host := s.egressBlocked(); blocked {
		s.mu.Lock()
		s.counters.EgressBlocked++
		s.mu.Unlock()
		writeErr(w, http.StatusForbidden, "egress_not_allowlisted",
			"model endpoint "+host+" is not on the egress allowlist")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 32<<20))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "cannot read body")
		return
	}
	var req chatRequest
	if err := json.Unmarshal(body, &req); err != nil || req.Model == "" {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid chat completion request")
		return
	}
	processed, findings, level, mapping, err := processBody(body, s.detector())
	if err != nil {
		writeErr(w, http.StatusBadRequest, "bad_request", "invalid chat completion request")
		return
	}
	// The request's bearer token is the sidecar's only credential:
	// heartbeats and policy refreshes authenticate with it (F23).
	// It is held in memory only and never written to disk.
	if token := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "); token != "" {
		s.noteToken(token)
		s.maybeRefreshPolicy(token)
	}
	dec := Decision{Time: time.Now(), Model: req.Model, DataLevel: level.String()}
	hasBanned := false
	for _, f := range findings {
		if f.Category == guard.CatBanned {
			hasBanned = true
		}
	}
	// Banned words never leave the machine. In dry-run mode the
	// request is only recorded, matching the gateway's DryRun.
	if hasBanned && !s.cfg.DryRun {
		dec.Decision = "block"
		s.record(dec, findings, 0)
		writeErr(w, http.StatusBadRequest, "sidecar_blocked",
			"request blocked by local privacy policy (banned content)")
		return
	}
	outBody := body
	redacted := 0
	if len(mapping) > 0 && !s.cfg.DryRun {
		outBody = processed
		redacted = len(mapping)
		dec.Decision = "redact"
	} else if s.cfg.DryRun && len(findings) > 0 {
		dec.Decision = "dry_run"
	} else {
		dec.Decision = "allow"
	}

	up, err := http.NewRequestWithContext(r.Context(), http.MethodPost,
		strings.TrimSuffix(s.cfg.GatewayURL, "/")+"/v1/chat/completions",
		bytes.NewReader(outBody))
	if err != nil {
		writeErr(w, http.StatusBadGateway, "bad_gateway", "cannot build upstream request")
		return
	}
	up.Header.Set("Content-Type", "application/json")
	if auth := r.Header.Get("Authorization"); auth != "" {
		up.Header.Set("Authorization", auth)
	}
	up.Header.Set("X-AgentGate-Sidecar", SidecarHeader)
	// The level is only ever raised, never lowered: the gateway
	// re-scans the (already redacted) text and takes the max.
	if level > store.LevelPublic {
		up.Header.Set("X-AgentGate-Data-Level", level.String())
	}
	if req.Stream {
		up.Header.Set("Accept", "text/event-stream")
	}
	resp, err := s.client.Do(up)
	if err != nil {
		// Gateway unreachable: enforce the cached policy offline
		// (backlog F23). Above the offline max level the call is
		// denied outright (fail-closed) and recorded as blocked;
		// below it the outage is retryable, recorded as
		// unreachable. Either way the decision is buffered for
		// the next heartbeat's backfill. Dry-run never blocks,
		// even offline.
		if !s.cfg.DryRun && !s.policyAllowsOffline(level) {
			dec.Decision = "offline_blocked"
			s.recordOffline(dec, findings, level)
			writeErr(w, http.StatusServiceUnavailable, "sidecar_offline_blocked",
				"request denied by cached offline policy: high data level while the enterprise gateway is unreachable")
			return
		}
		dec.Decision = "offline_unreachable"
		s.recordOffline(dec, findings, level)
		writeErr(w, http.StatusBadGateway, "upstream_unavailable", "enterprise gateway unreachable")
		return
	}
	defer resp.Body.Close()
	for _, h := range []string{"Content-Type", "X-AgentGate-Cache"} {
		if v := resp.Header.Get(h); v != "" {
			w.Header().Set(h, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	// The decision is recorded once the outcome is known, so an
	// offline attempt is never also counted as forwarded.
	s.record(dec, findings, redacted)
	if req.Stream {
		// Streaming restore with the same holdback rule as the
		// gateway (F10): never emit the last MaxPlaceholderLength
		// bytes until the stream ends, so a placeholder split
		// across chunks is restored whole.
		_ = restoreStream(w, resp.Body, mapping)
		return
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if len(mapping) > 0 {
		respBody = []byte(guard.Restore(string(respBody), mapping))
	}
	_, _ = w.Write(respBody)
}

// restoreStream copies an SSE (or any) response body while restoring
// placeholders. It mirrors the gateway's streamCopy (F10 holdback
// pattern): the whole buffered remainder is restored on every read
// and only the prefix beyond MaxPlaceholderLength is emitted, so a
// placeholder split across reads is restored whole — restoring only
// the emitted prefix would cut a placeholder in half at the boundary
// and leak it. A partial placeholder stays in the pending tail until
// its remaining bytes arrive. With no mapping the body passes
// through untouched.
func restoreStream(w io.Writer, r io.Reader, mapping map[string]string) error {
	if len(mapping) == 0 {
		_, err := io.Copy(w, r)
		return err
	}
	hold := guard.MaxPlaceholderLength(mapping)
	buf := make([]byte, 4096)
	var pending []byte
	for {
		n, err := r.Read(buf)
		if n > 0 {
			pending = append(pending, buf[:n]...)
			restored := guard.Restore(string(pending), mapping)
			if len(restored) > hold {
				cut := len(restored) - hold
				// Never split a multi-byte UTF-8 rune at the cut.
				for cut > 0 && cut < len(restored) && !utf8.RuneStart(restored[cut]) {
					cut--
				}
				if _, err := io.WriteString(w, restored[:cut]); err != nil {
					return err
				}
				pending = append([]byte(nil), restored[cut:]...)
			} else {
				pending = []byte(restored)
			}
		}
		if err != nil {
			if err == io.EOF {
				break
			}
			return err
		}
	}
	if len(pending) > 0 {
		_, err := io.WriteString(w, guard.Restore(string(pending), mapping))
		return err
	}
	return nil
}

// chatRequest mirrors the gateway's request shape (model/stream/
// messages) for processing; unknown top-level fields are preserved
// in raw and re-emitted unchanged.
type chatRequest struct {
	Model    string `json:"model"`
	Stream   bool   `json:"stream"`
	Messages []struct {
		Role    string          `json:"role"`
		Content json.RawMessage `json:"content"`
	} `json:"messages"`
}

// processBody scans every message (content + tool_calls arguments)
// and returns the redacted body, all findings, the implied data
// level, and the placeholder mapping (empty when nothing was found).
// The mapping is the caller's to hold in memory for this request
// only; it must never be persisted or sent anywhere.
func processBody(body []byte, det *guard.Detector) (out []byte, findings []guard.Finding, level store.DataLevel, mapping map[string]string, err error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(body, &top); err != nil {
		return nil, nil, store.LevelPublic, nil, err
	}
	rawMsgs, ok := top["messages"]
	if !ok {
		return nil, nil, store.LevelPublic, nil, fmt.Errorf("missing messages")
	}
	var msgs []map[string]json.RawMessage
	if err := json.Unmarshal(rawMsgs, &msgs); err != nil {
		return nil, nil, store.LevelPublic, nil, err
	}
	red := guard.NewRedactor()
	for i, m := range msgs {
		if c, ok := m["content"]; ok {
			nc, fs := redactText(c, det, red)
			findings = append(findings, fs...)
			m["content"] = nc
		}
		if tc, ok := m["tool_calls"]; ok {
			ntc, fs := redactToolCalls(tc, det, red)
			findings = append(findings, fs...)
			m["tool_calls"] = ntc
		}
		msgs[i] = m
	}
	level = guard.Classify(findings)
	mapping = red.Mapping()
	if len(mapping) == 0 {
		return body, findings, level, mapping, nil
	}
	nb, err := json.Marshal(msgs)
	if err != nil {
		return nil, nil, store.LevelPublic, nil, err
	}
	top["messages"] = nb
	out, err = json.Marshal(top)
	if err != nil {
		return nil, nil, store.LevelPublic, nil, err
	}
	return out, findings, level, mapping, nil
}

// redactText redacts one content value: a plain string, or a parts
// array whose text parts are redacted in place (other part fields,
// e.g. image_url, are preserved untouched).
func redactText(raw json.RawMessage, det *guard.Detector, red *guard.Redactor) (json.RawMessage, []guard.Finding) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		fs := det.Scan(s)
		return json.RawMessage(mustJSON(red.Redact(s, fs))), fs
	}
	var parts []map[string]json.RawMessage
	if json.Unmarshal(raw, &parts) == nil {
		var all []guard.Finding
		for i, p := range parts {
			if t, ok := p["text"]; ok {
				var ts string
				if json.Unmarshal(t, &ts) == nil {
					fs := det.Scan(ts)
					all = append(all, fs...)
					p["text"] = json.RawMessage(mustJSON(red.Redact(ts, fs)))
					parts[i] = p
				}
			}
		}
		b, _ := json.Marshal(parts)
		return b, all
	}
	return raw, nil
}

// redactToolCalls redacts the function arguments string of every
// tool call (arguments are request payload, same as content — F10).
func redactToolCalls(raw json.RawMessage, det *guard.Detector, red *guard.Redactor) (json.RawMessage, []guard.Finding) {
	var calls []map[string]json.RawMessage
	if json.Unmarshal(raw, &calls) != nil {
		return raw, nil
	}
	var all []guard.Finding
	for i, c := range calls {
		fnRaw, ok := c["function"]
		if !ok {
			continue
		}
		var fn map[string]json.RawMessage
		if json.Unmarshal(fnRaw, &fn) != nil {
			continue
		}
		argsRaw, ok := fn["arguments"]
		if !ok {
			continue
		}
		var args string
		if json.Unmarshal(argsRaw, &args) != nil {
			continue
		}
		fs := det.Scan(args)
		all = append(all, fs...)
		fn["arguments"] = json.RawMessage(mustJSON(red.Redact(args, fs)))
		nf, _ := json.Marshal(fn)
		c["function"] = nf
		calls[i] = c
	}
	b, _ := json.Marshal(calls)
	return b, all
}

func mustJSON(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]any{"error": map[string]any{"code": code, "message": msg}})
}
