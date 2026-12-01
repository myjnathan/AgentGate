package terminal_test

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/myjnathan/agentgate/internal/attest"
	"github.com/myjnathan/agentgate/internal/shadow"
	"github.com/myjnathan/agentgate/internal/terminal"
)

func TestPolicySnapshotVersion(t *testing.T) {
	a := terminal.NewPolicySnapshot([]string{"b", "a"}, []string{"x"}, false, "internal")
	b := terminal.NewPolicySnapshot([]string{"a", "b"}, []string{"x"}, false, "internal")
	if a.Version != b.Version {
		t.Fatalf("word order must not change the version: %s vs %s", a.Version, b.Version)
	}
	if !a.Verify() {
		t.Fatalf("fresh snapshot must verify")
	}
	c := terminal.NewPolicySnapshot([]string{"a", "b", "c"}, []string{"x"}, false, "internal")
	if c.Version == a.Version {
		t.Fatalf("different content must change the version")
	}
	d := terminal.NewPolicySnapshot([]string{"a", "b"}, []string{"x"}, true, "internal")
	if d.Version == a.Version {
		t.Fatalf("dry-run must change the version")
	}
	// Tampered content fails verification.
	tampered := a
	tampered.BannedWords = []string{"a", "b", "evil"}
	if tampered.Verify() {
		t.Fatalf("tampered snapshot must not verify")
	}
	// Unknown offline level falls back to internal.
	e := terminal.NewPolicySnapshot(nil, nil, false, "bogus")
	if e.OfflineMaxLevel != terminal.DefaultOfflineMaxLevel {
		t.Fatalf("want offline max %q, got %q", terminal.DefaultOfflineMaxLevel, e.OfflineMaxLevel)
	}
	if e.OfflineMaxLevelOrDefault() != terminal.DefaultOfflineMaxLevel {
		t.Fatalf("want default offline max, got %q", e.OfflineMaxLevelOrDefault())
	}
}

func TestPolicySnapshotDirectories(t *testing.T) {
	base := terminal.NewPolicySnapshot([]string{"a"}, nil, false, "internal")
	with := base.WithDirectories([]terminal.DirMapping{
		{Name: "机密资料", Level: "confidential"},
		{Name: "内部制度", Level: "internal"},
		{Name: "机密资料", Level: "internal"}, // duplicate name: highest wins
		{Name: "", Level: "public"},       // invalid: dropped
		{Name: "坏等级", Level: "bogus"},     // invalid: dropped
	})
	if !with.Verify() {
		t.Fatalf("snapshot with directories must verify")
	}
	if with.Version == base.Version {
		t.Fatalf("directories must change the version (old caches must refetch)")
	}
	if len(with.Directories) != 2 {
		t.Fatalf("want 2 valid mappings, got %+v", with.Directories)
	}
	// Sorted by name, duplicate resolved to the highest level.
	if with.Directories[0].Name != "内部制度" || with.Directories[1].Name != "机密资料" ||
		with.Directories[1].Level != "confidential" {
		t.Fatalf("directories not sorted/deduped: %+v", with.Directories)
	}
	// Tampered directories fail verification.
	tampered := with
	tampered.Directories = []terminal.DirMapping{{Name: "机密资料", Level: "public"}}
	if tampered.Verify() {
		t.Fatalf("tampered directories must not verify")
	}
	// The base snapshot is untouched.
	if len(base.Directories) != 0 {
		t.Fatalf("WithDirectories must not mutate the receiver")
	}
	// A snapshot without directories still verifies (old clients).
	if !base.Verify() {
		t.Fatalf("snapshot without directories must verify")
	}
}

func TestDirReadEventValidation(t *testing.T) {
	ev := terminal.DirReadEvent{Dir: "/data/secret", Level: "secret", Decision: "deny", Registered: true, At: time.Now()}
	if err := ev.Validate(); err != nil {
		t.Fatalf("valid event rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		mut  func(*terminal.DirReadEvent)
	}{
		{"empty dir", func(e *terminal.DirReadEvent) { e.Dir = "" }},
		{"bad level", func(e *terminal.DirReadEvent) { e.Level = "bogus" }},
		{"bad decision", func(e *terminal.DirReadEvent) { e.Decision = "maybe" }},
	} {
		e := ev
		tc.mut(&e)
		if err := e.Validate(); err == nil {
			t.Errorf("%s: want validation error, got nil", tc.name)
		}
	}
}

func TestPolicySnapshotAllowsOffline(t *testing.T) {
	s := terminal.NewPolicySnapshot(nil, nil, false, "internal")
	for _, tc := range []struct {
		level string
		want  bool
	}{
		{"public", true},
		{"internal", true},
		{"confidential", false},
		{"secret", false},
		{"bogus", false},
	} {
		if got := s.AllowsOffline(tc.level); got != tc.want {
			t.Errorf("AllowsOffline(%q) = %v, want %v", tc.level, got, tc.want)
		}
	}
}

func TestHeartbeatValidation(t *testing.T) {
	valid := terminal.Heartbeat{AgentType: "dsh", Version: "0.1.0", ConfigHash: strings.Repeat("ab", 32),
		Plugins: []string{"p1"}, GuardApplied: true, OS: "linux"}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid heartbeat rejected: %v", err)
	}
	for _, tc := range []struct {
		name string
		mut  func(*terminal.Heartbeat)
	}{
		{"empty version", func(h *terminal.Heartbeat) { h.Version = "" }},
		{"bad version", func(h *terminal.Heartbeat) { h.Version = "soon" }},
		{"bad config hash", func(h *terminal.Heartbeat) { h.ConfigHash = "zz" }},
		{"bad binary hash", func(h *terminal.Heartbeat) { h.BinaryHash = "not hex!" }},
		{"too many plugins", func(h *terminal.Heartbeat) {
			h.Plugins = make([]string, 101)
			for i := range h.Plugins {
				h.Plugins[i] = "p"
			}
		}},
		{"offline negative", func(h *terminal.Heartbeat) {
			h.Offline = &terminal.OfflineSummary{Events: -1}
		}},
		{"offline parts exceed events", func(h *terminal.Heartbeat) {
			h.Offline = &terminal.OfflineSummary{Events: 1, Blocked: 1, Unreachable: 1}
		}},
		{"offline window reversed", func(h *terminal.Heartbeat) {
			now := time.Now()
			h.Offline = &terminal.OfflineSummary{Events: 1, WindowStart: now, WindowEnd: now.Add(-time.Minute)}
		}},
		{"too many dir reads", func(h *terminal.Heartbeat) {
			h.DirReads = make([]terminal.DirReadEvent, 101)
			for i := range h.DirReads {
				h.DirReads[i] = terminal.DirReadEvent{Dir: "/data", Level: "public", Decision: "allow"}
			}
		}},
		{"bad dir read", func(h *terminal.Heartbeat) {
			h.DirReads = []terminal.DirReadEvent{{Dir: "/data", Level: "bogus", Decision: "allow"}}
		}},
	} {
		h := valid
		tc.mut(&h)
		if err := h.Validate(); err == nil {
			t.Errorf("%s: want validation error, got nil", tc.name)
		}
	}
}

func TestDriftReasons(t *testing.T) {
	rep := &attest.Report{AgentType: "dsh", Version: "0.0.9", GuardApplied: true}
	if got := terminal.DriftReasons(rep, nil); len(got) != 0 {
		t.Fatalf("no policy must mean no drift, got %v", got)
	}
	pol := &attest.Policy{AgentType: "dsh", MinVersion: "0.1.0", RequireReport: true}
	if got := terminal.DriftReasons(rep, pol); len(got) != 1 || got[0] != attest.ReasonVersionBelowMinimum {
		t.Fatalf("want [version_below_minimum], got %v", got)
	}
	rep.Version = "0.1.0"
	if got := terminal.DriftReasons(rep, pol); len(got) != 0 {
		t.Fatalf("passing report must have no drift, got %v", got)
	}
	// A blocked plugin is drift too, judged by the same appraisal.
	rep.Plugins = []string{"evil-plugin"}
	pol.BlockedPlugins = []string{"evil-plugin"}
	if got := terminal.DriftReasons(rep, pol); len(got) != 1 || got[0] != attest.ReasonBlockedPlugin {
		t.Fatalf("want [blocked_plugin], got %v", got)
	}
}

func TestTerminalStatus(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		age  time.Duration
		want string
	}{
		{0, terminal.StatusOnline},
		{4 * time.Minute, terminal.StatusOnline},
		{5*time.Minute + time.Second, terminal.StatusStale},
		{59 * time.Minute, terminal.StatusStale},
		{61 * time.Minute, terminal.StatusOffline},
		{25 * time.Hour, terminal.StatusOffline},
	} {
		rec := &terminal.Terminal{LastSeen: now.Add(-tc.age)}
		if got := rec.Status(now); got != tc.want {
			t.Errorf("age %v: want %s, got %s", tc.age, tc.want, got)
		}
	}
	rec := &terminal.Terminal{DriftReasons: []string{"version_below_minimum"}}
	if !rec.IsDrifted() {
		t.Fatalf("want drifted")
	}
	rec.DriftReasons = nil
	if rec.IsDrifted() {
		t.Fatalf("want not drifted")
	}
}

func TestConfigBaselineHelpers(t *testing.T) {
	pol := &attest.Policy{AgentType: "dsh", RequireReport: true, ConfigAssertions: []attest.ConfigAssertion{
		{Key: "audit_enabled", Op: "eq", Value: "true"},
		{Key: "model_endpoint", Op: "eq", Value: "https://gw.example/v1"},
	}}
	if got := terminal.ConfigDriftReason(nil, nil); got != "" {
		t.Fatalf("nil policy must mean no config drift, got %q", got)
	}
	// The heartbeat report carries Config through to the appraisal.
	hb := terminal.Heartbeat{AgentType: "dsh", Version: "1.0.0",
		Config:       map[string]string{"audit_enabled": "false", "model_endpoint": "https://gw.example/v1"},
		GuardApplied: true}
	rep := hb.Report()
	if rep.Config["audit_enabled"] != "false" {
		t.Fatalf("heartbeat report must carry config, got %v", rep.Config)
	}
	if got := terminal.ConfigFailedKeys(rep, pol); len(got) != 1 || got[0] != "audit_enabled" {
		t.Fatalf("want failed [audit_enabled], got %v", got)
	}
	if got := terminal.ConfigMissingKeys(rep, pol); len(got) != 0 {
		t.Fatalf("want no missing keys, got %v", got)
	}
	if got := terminal.ConfigDriftReason(rep, pol); got != attest.ReasonConfigAssertionFailed {
		t.Fatalf("want drift reason %q, got %q", attest.ReasonConfigAssertionFailed, got)
	}
	// A report without Config: nothing fails, everything asserted
	// is unverified, and there is no drift reason — the old-agent
	// path is flagged, not failed.
	old := (&terminal.Heartbeat{AgentType: "dsh", Version: "1.0.0", GuardApplied: true}).Report()
	if got := terminal.ConfigFailedKeys(old, pol); len(got) != 0 {
		t.Fatalf("old report must fail nothing, got %v", got)
	}
	if got := terminal.ConfigMissingKeys(old, pol); len(got) != 2 {
		t.Fatalf("old report must miss 2 keys, got %v", got)
	}
	if got := terminal.ConfigDriftReason(old, pol); got != "" {
		t.Fatalf("old report must not drift on config, got %q", got)
	}
	// A compliant report: no failed, no missing, no drift.
	good := (&terminal.Heartbeat{AgentType: "dsh", Version: "1.0.0", GuardApplied: true,
		Config: map[string]string{"audit_enabled": "true", "model_endpoint": "https://gw.example/v1"}}).Report()
	if got := terminal.ConfigFailedKeys(good, pol); len(got) != 0 {
		t.Fatalf("compliant report must fail nothing, got %v", got)
	}
	if got := terminal.ConfigMissingKeys(good, pol); len(got) != 0 {
		t.Fatalf("compliant report must miss nothing, got %v", got)
	}
	// Heartbeat validation still accepts a config map (bounded by
	// the report rules) and rejects a bad key.
	if err := hb.Validate(); err != nil {
		t.Fatalf("heartbeat with config must validate: %v", err)
	}
	badKey := hb
	badKey.Config = map[string]string{"Bad-Key": "true"}
	if err := badKey.Validate(); err == nil {
		t.Error("heartbeat with a bad config key must fail validation")
	}
}

func TestHeartbeatShadowValidation(t *testing.T) {
	hb := terminal.Heartbeat{AgentType: "dsh", Version: "1.0.0", GuardApplied: true,
		Shadow: []shadow.DetectedAgent{{AgentID: "claude-code", Name: "Claude Code", Evidence: shadow.EvidenceInstall}}}
	if err := hb.Validate(); err != nil {
		t.Fatalf("heartbeat with a shadow detection must validate: %v", err)
	}
	badEvidence := hb
	badEvidence.Shadow = []shadow.DetectedAgent{{AgentID: "codex", Name: "Codex", Evidence: "hearsay"}}
	if err := badEvidence.Validate(); err == nil {
		t.Error("heartbeat with bad shadow evidence must fail validation")
	}
	tooMany := hb
	tooMany.Shadow = make([]shadow.DetectedAgent, shadow.MaxPerHeartbeat+1)
	for i := range tooMany.Shadow {
		tooMany.Shadow[i] = shadow.DetectedAgent{AgentID: "agent", Name: "Agent", Evidence: shadow.EvidenceInstall}
	}
	if err := tooMany.Validate(); err == nil {
		t.Errorf("heartbeat with more than %d shadow detections must fail validation", shadow.MaxPerHeartbeat)
	}
	// A terminal record round-trips its shadow report through JSON
	// (the store persists the record as JSON).
	rec := &terminal.Terminal{ID: "term_x", UserID: "u1", AgentType: "dsh",
		ShadowAgents: []shadow.DetectedAgent{{AgentID: "codex", Name: "Codex", Version: "0.5.0", Evidence: shadow.EvidenceInstallProcess}}}
	b, err := json.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	var back terminal.Terminal
	if err := json.Unmarshal(b, &back); err != nil {
		t.Fatal(err)
	}
	if len(back.ShadowAgents) != 1 || back.ShadowAgents[0].AgentID != "codex" {
		t.Fatalf("shadow report must survive a JSON round-trip, got %+v", back.ShadowAgents)
	}
}
