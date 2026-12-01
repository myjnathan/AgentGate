package attest

import (
	"strings"
	"testing"
	"time"
)

func TestCompareVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int // sign only
	}{
		{"1.2.3", "1.2.3", 0},
		{"v1.2.3", "1.2.3", 0},
		{"1.2", "1.2.0", 0},
		{"1.10.0", "1.9.9", 1},
		{"2.0.0", "10.0.0", -1},
		{"0.1.0", "0.0.9", 1},
		{"1.2.3-beta", "1.2.3", -1},
		{"1.2.3", "1.2.3-beta", 1},
		{"1.2.3-alpha", "1.2.3-beta", 0}, // same numbers; prerelease ordering beyond "is prerelease" is out of scope
		{"", "0.1.0", -1},                // empty version is 0.0.0: fail-closed against any minimum
		{"garbage", "0.0.1", -1},
		{"1.2.3+build.5", "1.2.3", 0},
	}
	for _, c := range cases {
		got := CompareVersion(c.a, c.b)
		sign := 0
		if got < 0 {
			sign = -1
		} else if got > 0 {
			sign = 1
		}
		if sign != c.want {
			t.Errorf("CompareVersion(%q, %q) = %d, want sign %d", c.a, c.b, got, c.want)
		}
	}
	if !ValidVersion("1.2.3") || !ValidVersion("v0.1.0") || !ValidVersion("1.0.0-rc.1") {
		t.Error("well-formed versions must validate")
	}
	for _, bad := range []string{"", "1..2", "1.x", "a.b.c", "-1.2.3"} {
		if ValidVersion(bad) {
			t.Errorf("version %q must not validate", bad)
		}
	}
}

func TestEvaluate(t *testing.T) {
	policy := Policy{
		AgentType:           "dsh",
		MinVersion:          "1.2.0",
		AllowedConfigHashes: []string{"aabbcc"},
		AllowedPlugins:      []string{"files", "calendar"},
		BlockedPlugins:      []string{"shell-exec"},
		RequireGuard:        true,
		RequireReport:       true,
	}
	good := &Report{AgentType: "dsh", Version: "1.2.0", ConfigHash: "AABBCC",
		Plugins: []string{"files"}, GuardApplied: true, OS: "darwin"}
	if v := Evaluate(good, policy); v.Status != VerdictPass {
		t.Fatalf("good report: got %+v, want pass", v)
	}
	// Version below minimum.
	bad := *good
	bad.Version = "1.1.9"
	if v := Evaluate(&bad, policy); v.Status != VerdictDowngraded || !hasReason(v, ReasonVersionBelowMinimum) {
		t.Errorf("old version: got %+v, want downgraded/version_below_minimum", v)
	}
	// Config hash not on the allow-list.
	bad = *good
	bad.ConfigHash = "deadbeef"
	if v := Evaluate(&bad, policy); v.Status != VerdictDowngraded || !hasReason(v, ReasonConfigHashNotAllow) {
		t.Errorf("unknown config hash: got %+v", v)
	}
	// No config hash at all while one is pinned.
	bad = *good
	bad.ConfigHash = ""
	if v := Evaluate(&bad, policy); v.Status != VerdictDowngraded || !hasReason(v, ReasonConfigHashMissing) {
		t.Errorf("missing config hash: got %+v", v)
	}
	// Blocked plugin.
	bad = *good
	bad.Plugins = []string{"files", "shell-exec"}
	if v := Evaluate(&bad, policy); v.Status != VerdictDowngraded || !hasReason(v, ReasonBlockedPlugin) {
		t.Errorf("blocked plugin: got %+v", v)
	}
	// Plugin outside the allow-list.
	bad = *good
	bad.Plugins = []string{"files", "random-tool"}
	if v := Evaluate(&bad, policy); v.Status != VerdictDowngraded || !hasReason(v, ReasonPluginNotAllowed) {
		t.Errorf("unlisted plugin: got %+v", v)
	}
	// Guard rules not applied.
	bad = *good
	bad.GuardApplied = false
	if v := Evaluate(&bad, policy); v.Status != VerdictDowngraded || !hasReason(v, ReasonGuardNotApplied) {
		t.Errorf("guard off: got %+v", v)
	}
	// Several failures at once: all reasons are reported.
	bad = *good
	bad.Version = "0.9.0"
	bad.GuardApplied = false
	if v := Evaluate(&bad, policy); v.Status != VerdictDowngraded || len(v.Reasons) < 2 {
		t.Errorf("multiple failures: got %+v, want >= 2 reasons", v)
	}
	// No report while one is required.
	if v := Evaluate(nil, policy); v.Status != VerdictDowngraded || !hasReason(v, ReasonReportMissing) {
		t.Errorf("missing report: got %+v", v)
	}
	// No report while none is required: unverified, not downgraded.
	loose := policy
	loose.RequireReport = false
	if v := Evaluate(nil, loose); v.Status != VerdictUnverified {
		t.Errorf("missing optional report: got %+v, want unverified", v)
	}
	// Empty allow-lists mean "any value accepted".
	open := Policy{AgentType: "other", MinVersion: "0.1.0", RequireReport: true}
	any := &Report{AgentType: "other", Version: "9.9.9", ConfigHash: "whatever",
		Plugins: []string{"anything"}, GuardApplied: false}
	if v := Evaluate(any, open); v.Status != VerdictPass {
		t.Errorf("open policy: got %+v, want pass", v)
	}
	// Reasons never carry the offending value.
	bad = *good
	bad.ConfigHash = "deadbeef"
	if v := Evaluate(&bad, policy); len(v.Reasons) == 1 && v.Reasons[0] == "deadbeef" {
		t.Error("reasons must be category codes, never the offending value")
	}
}

// F20: a registered distribution baseline pins the binary hash.
// A report carrying the distributed binary passes; anything else
// (missing hash, or a hash the platform never distributed) is
// downgraded, and an empty list keeps the old "any binary" behaviour.
func TestEvaluateBinaryHashBaseline(t *testing.T) {
	const baseline = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	policy := Policy{
		AgentType:           "dsh",
		AllowedBinaryHashes: []string{baseline},
		RequireReport:       true,
	}
	good := &Report{AgentType: "dsh", Version: "1.0.0", BinaryHash: baseline}
	if v := Evaluate(good, policy); v.Status != VerdictPass {
		t.Fatalf("distributed binary: got %+v, want pass", v)
	}
	// Case-insensitive match (hex digests compare folded).
	upper := *good
	upper.BinaryHash = "0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF"
	if v := Evaluate(&upper, policy); v.Status != VerdictPass {
		t.Errorf("uppercase binary hash: got %+v, want pass", v)
	}
	bad := *good
	bad.BinaryHash = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
	if v := Evaluate(&bad, policy); v.Status != VerdictDowngraded || !hasReason(v, ReasonBinaryHashNotAllow) {
		t.Errorf("unknown binary: got %+v, want downgraded/binary_hash_not_allowed", v)
	}
	bad = *good
	bad.BinaryHash = ""
	if v := Evaluate(&bad, policy); v.Status != VerdictDowngraded || !hasReason(v, ReasonBinaryHashMissing) {
		t.Errorf("missing binary hash: got %+v, want downgraded/binary_hash_missing", v)
	}
	// No baseline registered: any binary passes (old behaviour).
	open := Policy{AgentType: "other", RequireReport: true}
	if v := Evaluate(good, open); v.Status != VerdictPass {
		t.Errorf("no baseline: got %+v, want pass", v)
	}
	if err := (Policy{AgentType: "dsh", AllowedBinaryHashes: []string{"not-hex"}}).Validate(); err == nil {
		t.Error("non-hex binary hash must fail policy validation")
	}
	if err := (Policy{AgentType: "dsh", AllowedBinaryHashes: []string{baseline}}).Validate(); err != nil {
		t.Errorf("hex binary hash must validate: %v", err)
	}
}

func TestReportAndPolicyValidate(t *testing.T) {
	if err := (Report{AgentType: "dsh", Version: "1.0.0"}).Validate(); err != nil {
		t.Errorf("minimal report must validate: %v", err)
	}
	if err := (Report{AgentType: "dsh", ConfigHash: "zz"}).Validate(); err == nil {
		t.Error("non-hex config hash must fail validation")
	}
	if err := (Report{AgentType: "dsh", Plugins: []string{""}}).Validate(); err == nil {
		t.Error("empty plugin name must fail validation")
	}
	if err := (Policy{AgentType: "dsh", MinVersion: "1.x"}).Validate(); err == nil {
		t.Error("invalid min_version must fail validation")
	}
	if err := (Policy{AgentType: "dsh", MinVersion: "1.2.0"}).Validate(); err != nil {
		t.Errorf("valid policy must validate: %v", err)
	}
}

// TestReportPluginDetailsValidate covers the F38 triple evidence:
// a present field must be well-formed, a missing one is allowed
// (old agents report names only).
func TestReportPluginDetailsValidate(t *testing.T) {
	ok := Report{AgentType: "dsh", Version: "1.0.0",
		PluginDetails: []PluginEvidence{
			{ID: "git-helper", Version: "1.2.3", Hash: "aabbcc", Source: "platform"},
			{ID: "name-only"},
		}}
	if err := ok.Validate(); err != nil {
		t.Errorf("valid details must validate: %v", err)
	}
	bad := []Report{
		{AgentType: "dsh", PluginDetails: []PluginEvidence{{ID: ""}}},
		{AgentType: "dsh", PluginDetails: []PluginEvidence{{ID: "x", Version: "soon"}}},
		{AgentType: "dsh", PluginDetails: []PluginEvidence{{ID: "x", Hash: "zz"}}},
		{AgentType: "dsh", PluginDetails: []PluginEvidence{{ID: "x", Source: strings.Repeat("s", 65)}}},
	}
	for i, r := range bad {
		if err := r.Validate(); err == nil {
			t.Errorf("details case %d must fail validation", i)
		}
	}
	many := Report{AgentType: "dsh"}
	for i := 0; i < 101; i++ {
		many.PluginDetails = append(many.PluginDetails, PluginEvidence{ID: "x"})
	}
	if err := many.Validate(); err == nil {
		t.Error("101 plugin details must fail validation")
	}
}

func hasReason(v Verdict, want string) bool {
	for _, r := range v.Reasons {
		if r == want {
			return true
		}
	}
	return false
}

func hasWarning(v Verdict, want string) bool {
	for _, w := range v.Warnings {
		if w == want {
			return true
		}
	}
	return false
}

// F40 slice 1: the version policy triple — banned versions and the
// forced-upgrade deadline — on top of the existing minimum version.
func TestEvaluateVersionPolicy(t *testing.T) {
	now := time.Date(2026, 11, 28, 8, 0, 0, 0, time.UTC)
	future := time.Date(2026, 12, 10, 0, 0, 0, 0, time.UTC)
	past := time.Date(2026, 11, 20, 0, 0, 0, 0, time.UTC)

	// Banned versions: exact match downgrades, even when the
	// version clears the minimum; "v" prefix counts as the same
	// version; anything else passes.
	blocked := Policy{AgentType: "dsh", MinVersion: "1.0.0",
		BlockedVersions: []string{"1.2.0", "1.2.1"}, RequireReport: true}
	bad := &Report{AgentType: "dsh", Version: "1.2.0"}
	if v := EvaluateAt(bad, blocked, now); v.Status != VerdictDowngraded || !hasReason(v, ReasonVersionBlocked) {
		t.Errorf("banned version: got %+v, want downgraded/version_blocked", v)
	}
	bad.Version = "v1.2.1"
	if v := EvaluateAt(bad, blocked, now); v.Status != VerdictDowngraded || !hasReason(v, ReasonVersionBlocked) {
		t.Errorf("banned version with v prefix: got %+v", v)
	}
	good := &Report{AgentType: "dsh", Version: "1.2.2"}
	if v := EvaluateAt(good, blocked, now); v.Status != VerdictPass {
		t.Errorf("unbanned version: got %+v, want pass", v)
	}
	// A banned version below the minimum carries both reasons.
	bad.Version = "1.2.0"
	bannedLow := blocked
	bannedLow.MinVersion = "1.5.0"
	if v := EvaluateAt(bad, bannedLow, now); v.Status != VerdictDowngraded ||
		!hasReason(v, ReasonVersionBlocked) || !hasReason(v, ReasonVersionBelowMinimum) {
		t.Errorf("banned + below minimum: got %+v, want both reasons", v)
	}

	// Forced-upgrade deadline: below the minimum before the
	// deadline passes with a warning; at/after it downgrades.
	deadlined := Policy{AgentType: "dsh", MinVersion: "2.0.0",
		MinVersionDeadline: &future, RequireReport: true}
	old := &Report{AgentType: "dsh", Version: "1.9.0"}
	if v := EvaluateAt(old, deadlined, now); v.Status != VerdictPass || !hasWarning(v, WarnVersionUpgradeDue) {
		t.Errorf("in grace period: got %+v, want pass/version_upgrade_due", v)
	}
	if v := EvaluateAt(old, deadlined, future); v.Status != VerdictDowngraded || !hasReason(v, ReasonVersionUpgradeOverdue) {
		t.Errorf("at deadline: got %+v, want downgraded/version_upgrade_overdue", v)
	}
	if v := EvaluateAt(old, deadlined, future.Add(24*time.Hour)); v.Status != VerdictDowngraded || !hasReason(v, ReasonVersionUpgradeOverdue) {
		t.Errorf("past deadline: got %+v, want downgraded/version_upgrade_overdue", v)
	}
	// At or above the minimum the deadline is irrelevant.
	newVer := &Report{AgentType: "dsh", Version: "2.0.0"}
	if v := EvaluateAt(newVer, deadlined, past); v.Status != VerdictPass || len(v.Warnings) > 0 {
		t.Errorf("current version: got %+v, want clean pass", v)
	}
	// A deadline without a minimum version has no effect.
	noMin := Policy{AgentType: "dsh", MinVersionDeadline: &past, RequireReport: true}
	if v := EvaluateAt(old, noMin, now); v.Status != VerdictPass {
		t.Errorf("deadline without minimum: got %+v, want pass", v)
	}
	// A warning never survives into a downgraded verdict: the
	// grace-period version fails on something else instead.
	guard := deadlined
	guard.RequireGuard = true
	unpatched := &Report{AgentType: "dsh", Version: "1.9.0", GuardApplied: false}
	if v := EvaluateAt(unpatched, guard, now); v.Status != VerdictDowngraded ||
		!hasReason(v, ReasonGuardNotApplied) || len(v.Warnings) > 0 {
		t.Errorf("downgraded verdict carries no warnings: got %+v", v)
	}

	// Validation: banned entries must be versions, list bounded.
	if err := (Policy{AgentType: "dsh", BlockedVersions: []string{"soon"}}).Validate(); err == nil {
		t.Error("non-version banned entry must fail policy validation")
	}
	if err := (Policy{AgentType: "dsh", BlockedVersions: []string{"1.2.0", "v1.2.1"}}).Validate(); err != nil {
		t.Errorf("valid banned versions must validate: %v", err)
	}
	many := Policy{AgentType: "dsh"}
	for i := 0; i < 101; i++ {
		many.BlockedVersions = append(many.BlockedVersions, "1.0.0")
	}
	if err := many.Validate(); err == nil {
		t.Error("101 banned versions must fail policy validation")
	}
}

func TestEvaluateConfigBaseline(t *testing.T) {
	now := time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)
	base := Policy{AgentType: "dsh", RequireReport: true, ConfigAssertions: []ConfigAssertion{
		{Key: "audit_enabled", Op: "eq", Value: "true"},
		{Key: "model_endpoint", Op: "eq", Value: "https://gw.example/v1"},
		{Key: "im_remote_enabled", Op: "eq", Value: "false"},
	}}
	full := map[string]string{
		"audit_enabled": "true", "model_endpoint": "https://gw.example/v1",
		"im_remote_enabled": "false",
	}
	// A matching report passes cleanly: no reasons, no unverified.
	good := &Report{AgentType: "dsh", Version: "1.0.0", Config: full}
	if v := EvaluateAt(good, base, now); v.Status != VerdictPass || len(v.Unverified) > 0 {
		t.Errorf("matching config: got %+v, want clean pass", v)
	}
	// One failed key downgrades under the default disposition, and
	// the failed key is named by the helper (the reason code alone
	// does not say which key).
	bad := &Report{AgentType: "dsh", Version: "1.0.0", Config: map[string]string{
		"audit_enabled": "false", "model_endpoint": "https://gw.example/v1",
		"im_remote_enabled": "false",
	}}
	if v := EvaluateAt(bad, base, now); v.Status != VerdictDowngraded || !hasReason(v, ReasonConfigAssertionFailed) {
		t.Errorf("audit disabled: got %+v, want downgraded/config_assertion_failed", v)
	}
	if keys := ConfigFailedKeys(bad, base); len(keys) != 1 || keys[0] != "audit_enabled" {
		t.Errorf("failed keys: got %v, want [audit_enabled]", keys)
	}
	// Two failed keys: still one reason code, both keys listed.
	bad.Config["model_endpoint"] = "https://evil.example/v1"
	if v := EvaluateAt(bad, base, now); v.Status != VerdictDowngraded {
		t.Errorf("two failed keys: got %+v, want downgraded", v)
	}
	if keys := ConfigFailedKeys(bad, base); len(keys) != 2 || keys[0] != "audit_enabled" || keys[1] != "model_endpoint" {
		t.Errorf("failed keys sorted: got %v, want [audit_enabled model_endpoint]", keys)
	}
	// "ne" means the value must differ: equal fails, different passes.
	nePol := Policy{AgentType: "dsh", ConfigAssertions: []ConfigAssertion{
		{Key: "model_endpoint", Op: "ne", Value: "https://evil.example/v1"},
	}}
	evil := &Report{Version: "1.0.0", Config: map[string]string{"model_endpoint": "https://evil.example/v1"}}
	if v := EvaluateAt(evil, nePol, now); v.Status != VerdictDowngraded {
		t.Errorf("ne equal value: got %+v, want downgraded", v)
	}
	evil.Config["model_endpoint"] = "https://gw.example/v1"
	if v := EvaluateAt(evil, nePol, now); v.Status != VerdictPass {
		t.Errorf("ne different value: got %+v, want pass", v)
	}
	// An empty Op is "eq".
	noOp := Policy{AgentType: "dsh", ConfigAssertions: []ConfigAssertion{
		{Key: "audit_enabled", Value: "true"},
	}}
	if v := EvaluateAt(bad, noOp, now); v.Status != VerdictDowngraded {
		t.Errorf("empty op means eq: got %+v, want downgraded", v)
	}
	// No config at all: pass, but every asserted key is unverified
	// — never a failure, never a downgrade. This is the old-agent
	// path: a sidecar that predates config reporting is flagged,
	// not failed.
	old := &Report{AgentType: "dsh", Version: "1.0.0"}
	if v := EvaluateAt(old, base, now); v.Status != VerdictPass || len(v.Unverified) != 3 {
		t.Errorf("no config: got %+v, want pass with 3 unverified keys", v)
	}
	if keys := ConfigMissingKeys(old, base); len(keys) != 3 ||
		keys[0] != "audit_enabled" || keys[1] != "im_remote_enabled" || keys[2] != "model_endpoint" {
		t.Errorf("missing keys sorted: got %v", keys)
	}
	// A partial report: the reported key is judged, the rest are
	// unverified. A failed key still downgrades while the missing
	// ones stay unverified on the same verdict.
	partial := &Report{AgentType: "dsh", Version: "1.0.0", Config: map[string]string{
		"audit_enabled": "false",
	}}
	if v := EvaluateAt(partial, base, now); v.Status != VerdictDowngraded ||
		!hasReason(v, ReasonConfigAssertionFailed) || len(v.Unverified) != 2 {
		t.Errorf("partial report: got %+v, want downgraded + 2 unverified", v)
	}
	// Dispositions: observe/warn record the failure without
	// downgrading (the heartbeat drift and live cut carry it);
	// block_sensitive downgrades like the default.
	for _, action := range []string{"observe", "warn"} {
		p := base
		p.ConfigAction = action
		if v := EvaluateAt(bad, p, now); v.Status != VerdictPass || hasReason(v, ReasonConfigAssertionFailed) {
			t.Errorf("action %s: got %+v, want pass without the reason", action, v)
		}
		// The failure is still discoverable for the heartbeat
		// and approval-time merge, whatever the disposition.
		if keys := ConfigFailedKeys(bad, p); len(keys) != 2 {
			t.Errorf("action %s: failed keys got %v, want 2", action, keys)
		}
	}
	block := base
	block.ConfigAction = "block_sensitive"
	if v := EvaluateAt(bad, block, now); v.Status != VerdictDowngraded || !hasReason(v, ReasonConfigAssertionFailed) {
		t.Errorf("block_sensitive: got %+v, want downgraded", v)
	}
	if got := ConfigActionOrDefault(Policy{}); got != "downgrade" {
		t.Errorf("empty config_action defaults to downgrade, got %q", got)
	}
	// No assertions: helpers are nil and evaluation is unaffected.
	if keys := ConfigFailedKeys(good, Policy{}); keys != nil {
		t.Errorf("no assertions: failed keys got %v, want nil", keys)
	}
	if keys := ConfigMissingKeys(good, Policy{}); keys != nil {
		t.Errorf("no assertions: missing keys got %v, want nil", keys)
	}
	if keys := ConfigFailedKeys(nil, base); keys != nil {
		t.Errorf("nil report: failed keys got %v, want nil", keys)
	}
	if keys := ConfigMissingKeys(nil, base); keys != nil {
		t.Errorf("nil report: missing keys got %v, want nil", keys)
	}
}

func TestConfigAssertionValidate(t *testing.T) {
	// Unknown key: the registry is closed so a typo cannot
	// silently never match.
	if err := (Policy{AgentType: "dsh", ConfigAssertions: []ConfigAssertion{
		{Key: "audit_enable", Value: "true"}}}).Validate(); err == nil {
		t.Error("unknown config key must fail policy validation")
	}
	// Bad op, duplicated key, bool value not true/false, empty
	// string value, bad disposition.
	bad := []Policy{
		{AgentType: "dsh", ConfigAssertions: []ConfigAssertion{{Key: "audit_enabled", Op: "gt", Value: "true"}}},
		{AgentType: "dsh", ConfigAssertions: []ConfigAssertion{
			{Key: "audit_enabled", Value: "true"}, {Key: "audit_enabled", Value: "false"}}},
		{AgentType: "dsh", ConfigAssertions: []ConfigAssertion{{Key: "audit_enabled", Value: "yes"}}},
		{AgentType: "dsh", ConfigAssertions: []ConfigAssertion{{Key: "model_endpoint", Value: ""}}},
		{AgentType: "dsh", ConfigAction: "panic"},
	}
	for i, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("bad policy %d must fail validation", i)
		}
	}
	many := Policy{AgentType: "dsh"}
	for i := 0; i < 33; i++ {
		many.ConfigAssertions = append(many.ConfigAssertions, ConfigAssertion{Key: "audit_enabled", Value: "true"})
	}
	if err := many.Validate(); err == nil {
		t.Error("33 assertions must fail policy validation (dup keys also fail)")
	}
	good := Policy{AgentType: "dsh", ConfigAction: "warn", ConfigAssertions: []ConfigAssertion{
		{Key: "audit_enabled", Value: "true"},
		{Key: "model_endpoint", Op: "ne", Value: "https://evil.example/v1"},
		{Key: "im_remote_enabled", Value: "false"},
	}}
	if err := good.Validate(); err != nil {
		t.Errorf("valid config baseline must validate: %v", err)
	}
	// Report validation: key shape, value length, entry count.
	if err := (Report{Config: map[string]string{"Audit_Enabled": "true"}}).Validate(); err == nil {
		t.Error("uppercase config key must fail report validation")
	}
	if err := (Report{Config: map[string]string{"a-b": "true"}}).Validate(); err == nil {
		t.Error("dash config key must fail report validation")
	}
	if err := (Report{Config: map[string]string{"audit_enabled": strings.Repeat("x", 257)}}).Validate(); err == nil {
		t.Error("over-long config value must fail report validation")
	}
	big := Report{Config: map[string]string{}}
	for i := 0; i < 33; i++ {
		big.Config["key_"+string(rune('a'+i/26))+string(rune('a'+i%26))] = "v"
	}
	if err := big.Validate(); err == nil {
		t.Error("33 config entries must fail report validation")
	}
}
