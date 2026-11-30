// Package attest implements agent attestation (backlog F14): a managed
// agent reports evidence about itself when it logs in, the platform
// verifies that evidence against an admin-configured appraisal policy,
// and only a passing agent receives a managed-tier token. Anything
// else is downgraded to BYOA and alerted.
//
// The role model follows IETF RATS (RFC 9334): the agent is the
// Attester producing Evidence (version / config hash / binary hash /
// plugin list / guard state); this package is the Verifier, appraising
// Evidence against Reference Values (allowed config hashes, minimum
// version, plugin allow/deny lists) under an Appraisal Policy; the
// Attestation Result (pass / downgraded / unverified) is consumed by
// the token issuer, which is the Relying Party. Freshness comes from
// the device-code login itself: a report is bound to one device code
// (code + polling secret, single use, 10-minute expiry), which plays
// the role of the RATS nonce — a report cannot be replayed against a
// later login.
//
// Honest limit, stated in docs/attestation.md: this round is
// *self-reported* software evidence. It stops misconfiguration and
// gives the platform an auditable downgrade decision; it does not
// stop a deliberately forged report. Hardware-rooted evidence (TPM
// quote, SPIRE-style platform attestation) is future work.
//
// No code is copied from another project here: RATS is an
// architecture document with no reference implementation, and the
// existing verifiers (SPIRE, Veraison) are whole attestation systems
// far larger than this feature. The evaluation below is ~150 lines of
// standard-library Go, written for this codebase (reuse-first check
// recorded in DEVLOG, 2026-11-22).
package attest

import (
	"fmt"
	"strconv"
	"strings"
	"time"
)

// Verdict statuses. "pass" issues the requested tier; "downgraded"
// issues a BYOA token instead; "unverified" means no appraisal policy
// applied (or the policy does not require a report and none was
// given) — the requested tier is issued but the token is marked
// unverified.
const (
	VerdictPass       = "pass"
	VerdictDowngraded = "downgraded"
	VerdictUnverified = "unverified"
)

// Report is the attestation evidence an agent submits with its
// device-code login. Hashes are hex digests of the agent's own
// gateway configuration (never of a secret) and of its binary; the
// plugin list names installed plugins. None of these fields is
// sensitive, but the audit trail records only verdicts and reason
// codes, never the hash values.
type Report struct {
	AgentType string `json:"agent_type"`
	Version   string `json:"version"`
	// ConfigHash and BinaryHash are hex digests (see above).
	ConfigHash string `json:"config_hash,omitempty"`
	BinaryHash string `json:"binary_hash,omitempty"`
	// Plugins is the name-only list old agents report. PluginDetails
	// is the F38 triple evidence (ID, version, content hash, source);
	// when present it is authoritative for plugin appraisal, and
	// Plugins is kept for display and for the F14 name-based
	// compatibility path.
	Plugins       []string         `json:"plugins,omitempty"`
	PluginDetails []PluginEvidence `json:"plugin_details,omitempty"`
	GuardApplied  bool             `json:"guard_applied"`
	OS            string           `json:"os,omitempty"`
}

// PluginEvidence is one installed plugin as reported by an agent:
// the F38 triple (ID, version, content SHA-256) plus install source
// ("platform" = distributed by AgentGate itself, "marketplace" =
// public market, "local" = side-loaded file, "" = unknown). Old
// agents report names only (Report.Plugins); those are matched by
// name and carry no version/hash evidence, so they can neither
// prove a version constraint nor be failed for a missing one.
type PluginEvidence struct {
	ID      string `json:"id"`
	Version string `json:"version,omitempty"`
	Hash    string `json:"hash,omitempty"`
	Source  string `json:"source,omitempty"`
}

// Policy is the appraisal policy plus reference values for one agent
// type, configured by an admin. Empty allow-lists mean "any value
// accepted"; a non-empty list is fail-closed (an absent or
// unlisted value fails).
//
// AllowedBinaryHashes is the F20 reference value: the SHA-256 of a
// package the platform itself distributed (backlog F20). An agent
// whose binary hash is not on this list fails attestation, so a
// tampered or side-loaded binary cannot pass as the distributed one.
//
// BlockedVersions is the F40 banned-version list: exact versions
// with a known vulnerability (or otherwise forbidden). A match
// downgrades the login no matter what else passes, so a bad build
// cannot hide behind a passing minimum version.
//
// MinVersionDeadline is the F40 forced-upgrade deadline: when set
// together with MinVersion, a version below the minimum is only a
// warning until the deadline — the agent keeps working while the
// admin's upgrade window runs — and becomes a downgrade once the
// deadline passes. Without a deadline the minimum bites at once,
// as before. A deadline without a minimum version has no effect.
type Policy struct {
	AgentType           string     `json:"agent_type"`
	MinVersion          string     `json:"min_version,omitempty"`
	BlockedVersions     []string   `json:"blocked_versions,omitempty"`
	MinVersionDeadline  *time.Time `json:"min_version_deadline,omitempty"`
	AllowedConfigHashes []string   `json:"allowed_config_hashes,omitempty"`
	AllowedBinaryHashes []string   `json:"allowed_binary_hashes,omitempty"`
	AllowedPlugins      []string   `json:"allowed_plugins,omitempty"`
	BlockedPlugins      []string   `json:"blocked_plugins,omitempty"`
	RequireGuard        bool       `json:"require_guard"`
	RequireReport       bool       `json:"require_report"`
}

// Verdict is the attestation result. Reasons are stable category
// codes (version_below_minimum, config_hash_not_allowed, ...), never
// the offending values, so they are safe to audit and alert on.
// Warnings are the same kind of code for non-failing findings: the
// verdict stays "pass", but the caller should surface the warning
// (the F40 upgrade grace period is the first use).
type Verdict struct {
	Status   string   `json:"status"` // pass | downgraded | unverified
	Reasons  []string `json:"reasons,omitempty"`
	Warnings []string `json:"warnings,omitempty"`
}

// Reason codes.
const (
	ReasonReportMissing       = "report_missing"
	ReasonVersionBelowMinimum = "version_below_minimum"
	// F40: the reported version is on the banned list, or the
	// forced-upgrade deadline for the minimum version has passed.
	ReasonVersionBlocked        = "version_blocked"
	ReasonVersionUpgradeOverdue = "version_upgrade_overdue"
	ReasonConfigHashMissing     = "config_hash_missing"
	ReasonConfigHashNotAllow    = "config_hash_not_allowed"
	ReasonBinaryHashMissing     = "binary_hash_missing"
	ReasonBinaryHashNotAllow    = "binary_hash_not_allowed"
	ReasonBlockedPlugin         = "blocked_plugin"
	ReasonPluginNotAllowed      = "plugin_not_allowed"
	// F38: triple-appraisal reasons. A version/hash/source failure
	// is reported with the specific code so the admin sees *why* a
	// plugin failed, not just that it did.
	ReasonPluginVersionMismatch = "plugin_version_mismatch"
	ReasonPluginHashMismatch    = "plugin_hash_mismatch"
	ReasonPluginUnknownSource   = "plugin_unknown_source"
	ReasonGuardNotApplied       = "guard_not_applied"
)

// Warning codes (verdict stays "pass").
const (
	// WarnVersionUpgradeDue: the reported version is below the
	// minimum, but the F40 forced-upgrade deadline has not passed
	// yet — the agent keeps working, the admin sees the clock.
	WarnVersionUpgradeDue = "version_upgrade_due"
)

// Validate checks a report's shape: bounded sizes and hex hashes, so
// a hostile client cannot stuff the audit log or the snapshot.
func (r Report) Validate() error {
	// AgentType is client-supplied and overwritten server-side from
	// the device code; it is only length-bounded here, never trusted.
	if len(r.AgentType) > 64 {
		return fmt.Errorf("agent_type too long")
	}
	if len(r.Version) > 64 {
		return fmt.Errorf("version too long")
	}
	if len(r.ConfigHash) > 128 || len(r.BinaryHash) > 128 {
		return fmt.Errorf("hash too long")
	}
	for _, h := range []string{r.ConfigHash, r.BinaryHash} {
		if h == "" {
			continue
		}
		for _, c := range h {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return fmt.Errorf("hash must be hex")
			}
		}
	}
	if len(r.Plugins) > 100 {
		return fmt.Errorf("too many plugins (max 100)")
	}
	for _, p := range r.Plugins {
		if len(p) == 0 || len(p) > 128 {
			return fmt.Errorf("plugin name must be 1-128 characters")
		}
	}
	// F38: triple evidence, same bounds. A missing version/hash/
	// source is allowed (old agents report names only); a present
	// one must be well-formed, so a hostile client cannot stuff
	// the snapshot with junk.
	if len(r.PluginDetails) > 100 {
		return fmt.Errorf("too many plugin details (max 100)")
	}
	for _, d := range r.PluginDetails {
		if len(d.ID) == 0 || len(d.ID) > 128 {
			return fmt.Errorf("plugin id must be 1-128 characters")
		}
		if len(d.Version) > 64 || (d.Version != "" && !ValidVersion(d.Version)) {
			return fmt.Errorf("plugin version %q is not a version", d.Version)
		}
		if len(d.Hash) > 128 || !isHex(d.Hash) {
			return fmt.Errorf("plugin hash must be hex")
		}
		if len(d.Source) > 64 {
			return fmt.Errorf("plugin source too long")
		}
	}
	if len(r.OS) > 64 {
		return fmt.Errorf("os too long")
	}
	return nil
}

// Validate checks a policy's shape.
func (p Policy) Validate() error {
	if len(p.AgentType) == 0 || len(p.AgentType) > 64 {
		return fmt.Errorf("agent_type must be 1-64 characters")
	}
	if p.MinVersion != "" && !ValidVersion(p.MinVersion) {
		return fmt.Errorf("min_version %q is not a version", p.MinVersion)
	}
	if len(p.BlockedVersions) > 100 {
		return fmt.Errorf("too many blocked versions (max 100)")
	}
	for _, v := range p.BlockedVersions {
		if v == "" || !ValidVersion(v) {
			return fmt.Errorf("blocked version %q is not a version", v)
		}
	}
	for _, h := range p.AllowedConfigHashes {
		if h == "" || len(h) > 128 {
			return fmt.Errorf("allowed config hash must be 1-128 characters")
		}
	}
	for _, h := range p.AllowedBinaryHashes {
		if h == "" || len(h) > 128 {
			return fmt.Errorf("allowed binary hash must be 1-128 characters")
		}
		for _, c := range h {
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				return fmt.Errorf("allowed binary hash must be hex")
			}
		}
	}
	for _, name := range append(append([]string{}, p.AllowedPlugins...), p.BlockedPlugins...) {
		if name == "" || len(name) > 128 {
			return fmt.Errorf("plugin name must be 1-128 characters")
		}
	}
	return nil
}

// Evaluate appraises a report against a policy at the current
// time. A nil report means the agent submitted no evidence for this
// login.
func Evaluate(report *Report, policy Policy) Verdict {
	return EvaluateAt(report, policy, time.Now())
}

// EvaluateAt is Evaluate with an explicit clock, so the F40
// forced-upgrade deadline is testable without waiting for a real
// deadline to pass. The deadline only changes the minimum-version
// rule; every other rule is time-independent.
func EvaluateAt(report *Report, policy Policy, now time.Time) Verdict {
	if report == nil {
		if policy.RequireReport {
			return Verdict{Status: VerdictDowngraded, Reasons: []string{ReasonReportMissing}}
		}
		return Verdict{Status: VerdictUnverified}
	}
	var reasons []string
	var warnings []string
	// F40: a banned version downgrades outright — exact match
	// (CompareVersion == 0, so "v1.2.0" and "1.2.0" are the same
	// ban), even when the version also clears the minimum.
	for _, banned := range policy.BlockedVersions {
		if CompareVersion(report.Version, banned) == 0 {
			reasons = append(reasons, ReasonVersionBlocked)
			break
		}
	}
	if policy.MinVersion != "" && CompareVersion(report.Version, policy.MinVersion) < 0 {
		switch {
		case policy.MinVersionDeadline != nil && now.Before(*policy.MinVersionDeadline):
			// Grace period: still pass, but warn — the setup
			// tool and the terminal inventory surface the
			// warning, so the upgrade is visible before it bites.
			warnings = append(warnings, WarnVersionUpgradeDue)
		case policy.MinVersionDeadline != nil:
			reasons = append(reasons, ReasonVersionUpgradeOverdue)
		default:
			reasons = append(reasons, ReasonVersionBelowMinimum)
		}
	}
	if len(policy.AllowedConfigHashes) > 0 {
		if report.ConfigHash == "" {
			reasons = append(reasons, ReasonConfigHashMissing)
		} else if !containsFold(policy.AllowedConfigHashes, report.ConfigHash) {
			reasons = append(reasons, ReasonConfigHashNotAllow)
		}
	}
	// F20: a distributed package's hash is the binary reference
	// value. Like the config hash list, an empty list means "any
	// binary accepted" — the check only bites once a baseline is
	// registered, so existing policies keep their old behaviour.
	if len(policy.AllowedBinaryHashes) > 0 {
		if report.BinaryHash == "" {
			reasons = append(reasons, ReasonBinaryHashMissing)
		} else if !containsFold(policy.AllowedBinaryHashes, report.BinaryHash) {
			reasons = append(reasons, ReasonBinaryHashNotAllow)
		}
	}
	for _, p := range report.Plugins {
		if containsFold(policy.BlockedPlugins, p) {
			reasons = append(reasons, ReasonBlockedPlugin)
			break
		}
	}
	if len(policy.AllowedPlugins) > 0 {
		for _, p := range report.Plugins {
			if !containsFold(policy.AllowedPlugins, p) {
				reasons = append(reasons, ReasonPluginNotAllowed)
				break
			}
		}
	}
	if policy.RequireGuard && !report.GuardApplied {
		reasons = append(reasons, ReasonGuardNotApplied)
	}
	if len(reasons) > 0 {
		return Verdict{Status: VerdictDowngraded, Reasons: reasons}
	}
	return Verdict{Status: VerdictPass, Warnings: warnings}
}

func containsFold(list []string, v string) bool {
	for _, s := range list {
		if strings.EqualFold(s, v) {
			return true
		}
	}
	return false
}

// isHex reports whether s is empty or all hex digits.
func isHex(s string) bool {
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// ValidVersion reports whether s looks like a dotted numeric version
// ("1.2.3", optionally with a leading "v" and a "-prerelease" suffix).
func ValidVersion(s string) bool {
	_, _, ok := parseVersion(s)
	return ok
}

// CompareVersion compares dotted numeric versions: negative if a < b,
// zero if equal, positive if a > b. A leading "v" is ignored, missing
// segments count as 0, and a "-prerelease" suffix sorts below the same
// release version. Non-numeric segments compare as 0 (an unparseable
// version is treated as 0.0.0 — fail-closed against any minimum).
func CompareVersion(a, b string) int {
	an, aPre, _ := parseVersion(a)
	bn, bPre, _ := parseVersion(b)
	for i := 0; i < len(an) || i < len(bn); i++ {
		var av, bv int
		if i < len(an) {
			av = an[i]
		}
		if i < len(bn) {
			bv = bn[i]
		}
		if av != bv {
			return av - bv
		}
	}
	// Same numbers: a prerelease is lower than the release.
	if aPre && !bPre {
		return -1
	}
	if !aPre && bPre {
		return 1
	}
	return 0
}

// parseVersion splits "v1.2.3-beta.1" into [1 2 3] and prerelease=true.
// It returns ok=false for an empty string or a string with no leading
// number at all.
func parseVersion(s string) (nums []int, prerelease bool, ok bool) {
	s = strings.TrimPrefix(s, "v")
	s = strings.TrimPrefix(s, "V")
	if s == "" {
		return nil, false, false
	}
	if i := strings.Index(s, "-"); i >= 0 {
		prerelease = true
		s = s[:i]
	}
	if i := strings.Index(s, "+"); i >= 0 {
		s = s[:i]
	}
	parts := strings.Split(s, ".")
	nums = make([]int, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			return nil, false, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, false, false
		}
		nums = append(nums, n)
	}
	return nums, prerelease, true
}
