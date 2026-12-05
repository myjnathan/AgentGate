// Package store holds AgentGate's data model and persistence.
//
// Night-one implementation: an in-memory store with JSON snapshot
// persistence in the data directory. The entity model follows the
// blueprint (docs/blueprint.md §7); the storage engine is scheduled to
// move to SQL (SQLite/PostgreSQL/MySQL) behind this same API.
package store

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"github.com/myjnathan/agentgate/internal/attest"
	"github.com/myjnathan/agentgate/internal/distrib"
	"github.com/myjnathan/agentgate/internal/egress"
	"github.com/myjnathan/agentgate/internal/pluginpol"
	"github.com/myjnathan/agentgate/internal/report"
	"github.com/myjnathan/agentgate/internal/terminal"
)

// Tier is the trust tier of an agent installation / token.
type Tier string

const (
	TierManaged Tier = "managed" // 受管级: passed admission, may read encrypted files
	TierBYOA    Tier = "byoa"    // 自带级: employee's own agent, general capabilities only
)

// TrustType is the trust tier of a model channel's deployment: where the
// data physically goes and what the provider promises. Routing binds to
// the trust type, not to whether the enterprise owns a model (F17):
// most companies have no model of their own, no GPU and no ops team, so
// "private model" cannot be the default. Gradient:
//   - signed_cloud: contracted cloud model (zero-retention / no-training
//     commitment) — public/internal data, and confidential data only
//     after gateway desensitization.
//   - dedicated_cloud: vendor dedicated cloud / VPC deployment —
//     confidential data as-is (optional upgrade path).
//   - local_model: small on-device model — the only trust type that may
//     receive top-secret data; otherwise the request is blocked with an
//     explicit "no compliant channel" reason.
type TrustType string

const (
	TrustSignedCloud    TrustType = "signed_cloud"    // 签约云
	TrustDedicatedCloud TrustType = "dedicated_cloud" // 专有云 / VPC
	TrustLocalModel     TrustType = "local_model"     // 本地小模型
)

func (t TrustType) String() string { return string(t) }

func (t TrustType) MarshalJSON() ([]byte, error) {
	return json.Marshal(string(t))
}

func (t *TrustType) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if s == "" {
		*t = TrustSignedCloud
		return nil
	}
	v, ok := ParseTrustType(s)
	if !ok {
		return fmt.Errorf("invalid trust type %q", s)
	}
	*t = v
	return nil
}

// ParseTrustType parses "signed_cloud|dedicated_cloud|local_model".
func ParseTrustType(s string) (TrustType, bool) {
	switch s {
	case "signed_cloud":
		return TrustSignedCloud, true
	case "dedicated_cloud":
		return TrustDedicatedCloud, true
	case "local_model":
		return TrustLocalModel, true
	}
	return "", false
}

// DataLevel is the classification of content flowing through the gateway.
type DataLevel int

const (
	LevelPublic       DataLevel = 0 // 公开
	LevelInternal     DataLevel = 1 // 内部
	LevelConfidential DataLevel = 2 // 机密
	LevelSecret       DataLevel = 3 // 绝密
)

func (l DataLevel) String() string {
	switch l {
	case LevelPublic:
		return "public"
	case LevelInternal:
		return "internal"
	case LevelConfidential:
		return "confidential"
	case LevelSecret:
		return "secret"
	}
	return "unknown"
}

func (l DataLevel) MarshalJSON() ([]byte, error) {
	return json.Marshal(l.String())
}

func (l *DataLevel) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		// tolerate numeric form from older snapshots
		var n int
		if err2 := json.Unmarshal(b, &n); err2 == nil {
			*l = DataLevel(n)
			return nil
		}
		return err
	}
	v, ok := ParseDataLevel(s)
	if !ok {
		return fmt.Errorf("invalid data level %q", s)
	}
	*l = v
	return nil
}

// ParseDataLevel parses "public|internal|confidential|secret".
func ParseDataLevel(s string) (DataLevel, bool) {
	switch s {
	case "public":
		return LevelPublic, true
	case "internal":
		return LevelInternal, true
	case "confidential":
		return LevelConfidential, true
	case "secret":
		return LevelSecret, true
	}
	return LevelPublic, false
}

type User struct {
	ID           string `json:"id"`
	Username     string `json:"username"`
	DisplayName  string `json:"display_name"`
	PasswordHash string `json:"password_hash"`
	Department   string `json:"department"`
	Role         string `json:"role"` // admin | security | auditor | operator | employee
	// RoleSource records who last set Role: "local" (an admin changed
	// it in the console) or "oidc" (set by the OIDC group mapping,
	// backlog F26). Empty on legacy rows means "local" for local
	// accounts and "oidc" for OIDC-provisioned accounts (they were
	// JIT-created before this field existed).
	RoleSource string `json:"role_source,omitempty"`
	Disabled   bool   `json:"disabled"`
	// OIDCSubject is the IdP "sub" for users provisioned via OIDC
	// (backlog F9); empty for local accounts. AuthSource is
	// "local" or "oidc" and records how the account was created.
	OIDCSubject string `json:"oidc_subject,omitempty"`
	AuthSource  string `json:"auth_source,omitempty"`
	// Email is the corporate mailbox, filled by OIDC login (F9) or
	// org sync (F21); it is the key for auto-linking a directory
	// identity to an existing platform account.
	Email string `json:"email,omitempty"`
	// ExternalIdentities are the third-party directory identities
	// bound to this account (backlog F21): one entry per provider
	// (dingtalk / feishu / wecom). Bound by org sync (email match
	// or subject match) or by an admin bind; unbinding only removes
	// the link, never the account.
	ExternalIdentities []ExternalIdentity `json:"external_identities,omitempty"`
}

// ExternalIdentity is one third-party directory identity bound to a
// platform user (backlog F21). Subject is the provider-scoped
// stable key, e.g. "dingtalk:<corpID>:<userID>".
type ExternalIdentity struct {
	Provider   string `json:"provider"` // dingtalk | feishu | wecom
	ExternalID string `json:"external_id"`
	Subject    string `json:"subject"`
}

type Device struct {
	ID       string    `json:"id"`
	UserID   string    `json:"user_id"`
	Name     string    `json:"name"`
	LastSeen time.Time `json:"last_seen"`
}

// APIToken is a tiered token issued to an agent installation.
// Only the SHA-256 hash of the token is stored.
type APIToken struct {
	ID         string    `json:"id"`
	Hash       string    `json:"hash"`
	UserID     string    `json:"user_id"`
	DeviceID   string    `json:"device_id"`
	AgentType  string    `json:"agent_type"` // dsh | claude-code | codex | workbuddy | other
	Tier       Tier      `json:"tier"`
	ExpiresAt  time.Time `json:"expires_at"`
	Revoked    bool      `json:"revoked"`
	CreatedAt  time.Time `json:"created_at"`
	MonthlyCap int64     `json:"monthly_cap_tokens"` // 0 = unlimited
	UsedTokens int64     `json:"used_tokens"`
	// RPM/TPM are the per-minute rate limits for this token
	// (backlog F3). 0 = fall back to the tier default.
	RPM int `json:"rpm_limit"`
	TPM int `json:"tpm_limit"`
	// Attested records whether this token was issued after a passing
	// agent attestation (backlog F14); AttestVerdict is the
	// attestation result at issuance ("pass" | "downgraded" |
	// "unverified"). A managed-tier token with Attested=false was
	// issued without an applicable policy or without a required
	// report (unverified), never after a failed attestation — a
	// failed attestation is downgraded to BYOA instead.
	Attested      bool   `json:"attested"`
	AttestVerdict string `json:"attest_verdict,omitempty"`
}

// Webhook is an alert delivery target (backlog F5). SecretEnc holds
// the optional HMAC signing secret encrypted with the master key
// (AES-GCM, see package secretbox); it is persisted, like
// ChannelKey.Enc, so admin-configured webhooks survive restarts. The
// plaintext secret and the full URL query (which may carry a bot key)
// are never returned by the API.
type Webhook struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	URL       string    `json:"url"`
	Kind      string    `json:"kind"` // generic | wecom | dingtalk | feishu
	SecretEnc string    `json:"secret_enc,omitempty"`
	Enabled   bool      `json:"enabled"`
	CreatedAt time.Time `json:"created_at"`
}

// UpstreamServer is a federated upstream MCP server (backlog F6).
// Its tools are exposed through AgentGate's own /mcp endpoint under
// the "<name>.<tool>" namespace. AuthTokenEnc holds the optional
// bearer token for the upstream, encrypted with the master key
// (AES-GCM, see package secretbox); it is never returned by the API.
// MaxDataLevel caps the data level that may be sent to this upstream;
// MinTier is the lowest token tier allowed to call its tools.
// ToolRisks declares the F41 action risk per upstream tool name
// (readonly / write / external / exec); a tool with no entry defaults
// to write (strict).
type UpstreamServer struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"` // namespace, e.g. "hr"
	URL          string            `json:"url"`
	AuthTokenEnc string            `json:"-"`
	HasToken     bool              `json:"has_token"`
	MaxDataLevel DataLevel         `json:"max_data_level"`
	MinTier      Tier              `json:"min_tier"`
	ToolRisks    map[string]string `json:"tool_risks,omitempty"`
	Enabled      bool              `json:"enabled"`
	CreatedAt    time.Time         `json:"created_at"`
}

// RESTTool is a registered REST endpoint exposed as an MCP tool
// (backlog F7). It appears in /mcp tools/list as "rest.<name>" and a
// call is translated into one HTTP request: path template parameters
// ({{param}}) are substituted and URL-escaped, the remaining
// arguments go to the query string (GET/DELETE) or a JSON body
// (POST/PUT/PATCH). AuthTokenEnc holds the optional hosted credential,
// injected as an Authorization header and decrypted only at call
// time; it is never returned by the API. InputSchema is the JSON
// Schema (object) the arguments are validated against before any
// request is built. MaxDataLevel caps the data level that may be sent
// to this endpoint; MinTier is the lowest token tier allowed to call it.
// Risk is the F41 action risk (readonly / write / external / exec);
// an empty value predates F41 and is treated as write (strict).
type RESTTool struct {
	ID           string            `json:"id"`
	Name         string            `json:"name"`
	Description  string            `json:"description"`
	BaseURL      string            `json:"base_url"`
	Method       string            `json:"method"`
	Path         string            `json:"path"`
	Headers      map[string]string `json:"headers,omitempty"`
	AuthTokenEnc string            `json:"-"`
	HasToken     bool              `json:"has_token"`
	InputSchema  json.RawMessage   `json:"input_schema"`
	MaxDataLevel DataLevel         `json:"max_data_level"`
	MinTier      Tier              `json:"min_tier"`
	Risk         string            `json:"risk,omitempty"`
	Enabled      bool              `json:"enabled"`
	CreatedAt    time.Time         `json:"created_at"`
}

type DeviceCode struct {
	Code      string    `json:"code"`   // user-facing code, e.g. AG-XXXXXX
	Secret    string    `json:"secret"` // polling secret held by the setup tool
	AgentType string    `json:"agent_type"`
	Tier      Tier      `json:"tier"`
	Status    string    `json:"status"` // pending | approved | denied
	TokenID   string    `json:"token_id,omitempty"`
	Token     string    `json:"-"` // plaintext token, delivered once on poll after approval
	ExpiresAt time.Time `json:"expires_at"`
	// Attestation is the evidence the agent submitted with this code
	// (backlog F14); AttestVerdict/AttestReasons are the evaluation
	// result at submission time (re-evaluated against the current
	// policy at approval). Empty verdict means no report was ever
	// submitted for this code.
	Attestation   *attest.Report `json:"attestation,omitempty"`
	AttestVerdict string         `json:"attest_verdict,omitempty"`
	AttestReasons []string       `json:"attest_reasons,omitempty"`
}

// ChannelKey is one upstream API key held by a channel (backlog F12).
// Keys are addressed by stable index (0 = the key the channel was
// created with) — the same indexing new-api uses for its per-key status
// list (QuantumNous/new-api, AGPL-3.0, model/channel.go; reused under
// Nathan's 2026-11-21 reuse-first instruction, AGPL-3.0 is compatible
// with this project's AGPL-3.0). Enc holds the key AES-GCM-encrypted
// with the master key (see package secretbox); it is persisted (like
// Webhook.SecretEnc) so channels survive restarts and volume restores,
// and never returned by the API — only Masked (last 4 chars) is ever
// displayed. Disabled marks a key the gateway removed after the
// upstream rejected it with 401, or an admin disabled by hand;
// DisabledReason/DisabledAt record why and when. Like channel health
// (F1), the disabled state is runtime-only (json:"-"): a restart
// re-enables keys and the gateway re-proves them against the upstream.
type ChannelKey struct {
	Enc    string `json:"enc,omitempty"`
	Masked string `json:"masked"`
	// ExpiresAt is the admin-set expiry date of this upstream key
	// (backlog F44); nil means the key never expires. CreatedAt is
	// when the key was added, for the key asset view. ReminderLevel
	// is the highest expiry-reminder level already alerted for this
	// key ("30d" | "7d" | "1d" | "expired"); it dedups reminders
	// across restarts and repeated sweeps.
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at,omitempty"`
	ReminderLevel  string     `json:"reminder_level,omitempty"`
	Disabled       bool       `json:"-"`
	DisabledReason string     `json:"-"`
	DisabledAt     time.Time  `json:"-"`
}

// ModelPrice is the per-model price of one channel, in USD per
// million tokens (backlog F13). The shape follows LiteLLM's model
// cost table (input_cost_per_token / output_cost_per_token, scaled
// to per-million for readability): a model may cost differently to
// prompt and to complete, and the price is configured per channel
// because the same model can be bought at different rates from
// different providers. No price means the model is unpriced —
// calls are still served and audited, but stats report them as
// unpriced instead of inventing a cost.
type ModelPrice struct {
	InputPerMillion  float64 `json:"input_per_million"`
	OutputPerMillion float64 `json:"output_per_million"`
}

// DepartmentBudget is a monthly spend cap for one department
// (backlog F13). The month is the calendar month in UTC and resets
// on the 1st at 00:00 UTC (Portkey's monthly reset). MonthlyCapUSD
// is the hard cap: once the department's spend this month reaches
// it, the gateway rejects further model calls with 429
// department_budget_exceeded until the next month. AlertThreshold,
// when > 0, is the fraction of the cap (e.g. 0.8) at which one
// warning audit event (and, via F5, one alert) fires per month.
type DepartmentBudget struct {
	ID             string    `json:"id"`
	Department     string    `json:"department"`
	MonthlyCapUSD  float64   `json:"monthly_cap_usd"`
	AlertThreshold float64   `json:"alert_threshold"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// Channel is an upstream model provider. Keys holds every upstream API
// key for this channel (index 0 is the primary key); the gateway
// round-robins across the enabled keys and auto-disables any key the
// upstream rejects with 401 (F12). Keys are persisted AES-GCM-encrypted
// (see ChannelKey); a channel snapshotted before that change loads with
// no keys and keeps its previous behaviour until an admin re-enters
// them. At most MaxChannelKeys keys.
type Channel struct {
	ID      string       `json:"id"`
	Name    string       `json:"name"`
	BaseURL string       `json:"base_url"`
	Keys    []ChannelKey `json:"keys,omitempty"`
	Models  []string     `json:"models"`
	// Pricing maps model name -> price per million tokens (F13).
	// A model without an entry is unpriced.
	Pricing map[string]ModelPrice `json:"pricing,omitempty"`
	// MaxDataLevel is the highest data level this channel may receive.
	// Public-cloud channels are typically LevelInternal; private
	// deployments may be LevelSecret.
	MaxDataLevel DataLevel `json:"max_data_level"`
	// TrustType is where the data goes and what the deployment promises
	// (signed_cloud | dedicated_cloud | local_model, F17). Empty in
	// snapshots written before F17 means signed_cloud.
	TrustType TrustType `json:"trust_type"`
	Weight    int       `json:"weight"`
	Disabled  bool      `json:"disabled"`
	Failures  int       `json:"-"`
	// ConsecutiveFailures counts retryable failures since the last
	// success; reaching the gateway's fail threshold cools the channel
	// down (see internal/gateway). Runtime-only, never persisted.
	ConsecutiveFailures int `json:"-"`
	// CooldownUntil is set when the channel enters cooldown; while
	// time.Now() is before it, the gateway never picks this channel.
	CooldownUntil time.Time `json:"-"`
}

// MaxChannelKeys caps the upstream API keys one channel may hold
// (F12): enough for a rotation set, small enough to keep the 401
// retry loop inside one request bounded.
const MaxChannelKeys = 10

// KeyCount returns the number of upstream keys on the channel.
func (c *Channel) KeyCount() int { return len(c.Keys) }

// EnabledKeyCount returns how many of the channel's keys are enabled.
func (c *Channel) EnabledKeyCount() int {
	n := 0
	for _, k := range c.Keys {
		if !k.Disabled {
			n++
		}
	}
	return n
}

// PrimaryMasked returns the masked form of the first key ("" when the
// channel has no key yet); it is what the management API displays.
func (c *Channel) PrimaryMasked() string {
	if len(c.Keys) == 0 {
		return ""
	}
	return c.Keys[0].Masked
}

// TrustTypeOrDefault returns the channel's trust type; channels stored
// before F17 have none and are treated as signed cloud (the previous
// default: a public-cloud channel capped at internal data).
func (c *Channel) TrustTypeOrDefault() TrustType {
	if c.TrustType == "" {
		return TrustSignedCloud
	}
	return c.TrustType
}

// Health reports the runtime health of the channel:
// "disabled" | "cooling_down" | "healthy".
func (c *Channel) Health(now time.Time) string {
	if c.Disabled {
		return "disabled"
	}
	if !c.CooldownUntil.IsZero() && now.Before(c.CooldownUntil) {
		return "cooling_down"
	}
	return "healthy"
}

type Skill struct {
	ID        string    `json:"id"`
	Name      string    `json:"name"`
	Version   string    `json:"version"`
	Content   string    `json:"content"` // SKILL.md body
	Scope     string    `json:"scope"`   // comma-separated departments, or "*"
	Status    string    `json:"status"`  // draft | in_review | published | rejected
	AuthorID  string    `json:"author_id"`
	Checksum  string    `json:"checksum"`
	UpdatedAt time.Time `json:"updated_at"`
}

type KBDoc struct {
	ID         string    `json:"id"`
	Title      string    `json:"title"`
	Content    string    `json:"content"`
	Department string    `json:"department"`
	Level      DataLevel `json:"level"`
	Version    int       `json:"version"`
}

// KBFolderSource maps a shared folder to a data level (backlog F18):
// every supported file under Path is indexed into the knowledge base
// at this level. The index itself lives in memory (internal/folderkb);
// only the registration is persisted here.
type KBFolderSource struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Path       string    `json:"path"`
	Level      DataLevel `json:"level"`
	Department string    `json:"department,omitempty"` // owning department; feeds the F19 semantic-entry tag (empty = folder name)
	Enabled    bool      `json:"enabled"`
	CreatedAt  time.Time `json:"created_at"`
}

// OnboardingState is the persisted first-run delivery state
// (backlog F34): the launch phase, the applied industry template
// and the wizard checklist. A nil value on an old snapshot means
// "never onboarded": the server fills it at boot (fresh installs
// start in observe, existing installs keep block).
type OnboardingState struct {
	// LaunchPhase is observe | warn | block; "" means unset.
	LaunchPhase string `json:"launch_phase"`
	// TemplateID is the applied industry template, if any.
	TemplateID string `json:"template_id,omitempty"`
	// ConservativeApplied records that the "保守模式" preset package
	// was applied (phase observe, both tiers redacted, weekly
	// report cadence declared).
	ConservativeApplied bool `json:"conservative_applied,omitempty"`
	// ReportCadence is the declared compliance-report rhythm
	// ("weekly"); the report itself is still generated from the
	// reports page — no scheduled generation exists yet.
	ReportCadence string `json:"report_cadence,omitempty"`
	// AppliedCustomWords are the template custom words applied to
	// the gateway detector, so a restart re-applies them (the
	// gateway's word lists otherwise come from env at boot only).
	AppliedCustomWords []string `json:"applied_custom_words,omitempty"`
	// MasterKeyBackedUp is the operator's manual checklist ack that
	// the master key is backed up (losing it loses every encrypted
	// channel key and webhook secret).
	MasterKeyBackedUp bool `json:"master_key_backed_up,omitempty"`
	// CompletedAt is when the first-run wizard was finished; nil
	// means the onboarding card stays on the dashboard.
	CompletedAt *time.Time `json:"completed_at,omitempty"`
}

type State struct {
	Users       map[string]*User           `json:"users"`
	Devices     map[string]*Device         `json:"devices"`
	Tokens      map[string]*APIToken       `json:"tokens"` // by ID
	DeviceCodes map[string]*DeviceCode     `json:"device_codes"`
	Channels    map[string]*Channel        `json:"channels"`
	Skills      map[string]*Skill          `json:"skills"`
	KBDocs      map[string]*KBDoc          `json:"kb_docs"`
	Webhooks    map[string]*Webhook        `json:"webhooks"`
	Upstreams   map[string]*UpstreamServer `json:"upstreams"`
	RESTTools   map[string]*RESTTool       `json:"rest_tools"`
	Prompts     map[string]*PromptTemplate `json:"prompts"`
	// Budgets holds the monthly department spend caps (backlog F13),
	// keyed by budget ID; at most one budget per department.
	Budgets map[string]*DepartmentBudget `json:"budgets"`
	// KBFolderSources registers shared folders as knowledge-base
	// sources (backlog F18); the file index is rebuilt in memory.
	KBFolderSources map[string]*KBFolderSource `json:"kb_folder_sources"`
	// AttestationPolicies holds the appraisal policy per agent type
	// (backlog F14), keyed by agent type; an agent type with no entry
	// has no attestation requirement.
	AttestationPolicies map[string]*attest.Policy `json:"attestation_policies"`
	// PluginPolicies holds the plugin allow/deny-list policies
	// (backlog F38), keyed by policy ID. An empty map means no
	// plugin appraisal: login and heartbeat evaluate only the F14
	// name lists.
	PluginPolicies map[string]*pluginpol.PluginPolicy `json:"plugin_policies"`
	// EgressPolicy is the terminal egress allowlist (backlog F45):
	// the manual entries of the policy; channel-derived entries
	// are computed at read time, never stored. Nil in snapshots
	// written before F45 means the default policy (enabled, no
	// manual entries).
	EgressPolicy *egress.Policy `json:"egress_policy,omitempty"`
	// Packages holds the hosted install packages (backlog F20),
	// keyed by package ID; the files live under the distrib registry
	// root (<data>/packages/<id>/<filename>).
	Packages map[string]*distrib.Package `json:"packages"`
	// PackageUploads holds in-progress resumable uploads (backlog
	// F20), keyed by upload ID; the partial bytes live on disk, so
	// a session survives a restart.
	PackageUploads map[string]*distrib.Upload `json:"package_uploads"`
	// OrgProviders holds the third-party directory providers
	// (backlog F21: dingtalk / feishu / wecom), keyed by provider
	// ID; the app secret is encrypted with the master key and
	// never echoed back.
	OrgProviders map[string]*OrgProvider `json:"org_providers"`
	// KnowledgePackages holds the curated knowledge packages
	// (backlog F22), keyed by package ID; each package is a
	// recipe (sources + references) plus versioned synthesis.
	KnowledgePackages map[string]*KnowledgePackage `json:"knowledge_packages"`
	// Terminals holds the continuous terminal inventory (backlog
	// F23), keyed by terminal ID; one record per (user, agent
	// type), maintained by sidecar heartbeats.
	Terminals map[string]*terminal.Terminal `json:"terminals"`
	// ShadowDismissals holds the admin false-positive marks on
	// unmanaged shadow-AI detections (backlog F43 slice 2), keyed
	// by ShadowDismissalKey (terminal ID + "/" + agent ID). A
	// dismissed detection stays hidden from the unmanaged list
	// until restored, even if the agent is uninstalled and later
	// re-detected — the admin already judged this pair.
	ShadowDismissals map[string]*ShadowDismissal `json:"shadow_dismissals,omitempty"`
	// Exceptions holds the high-data-level call exception requests
	// (backlog F24), keyed by exception ID; an approved record
	// carries the hash of its one-time grant token.
	Exceptions map[string]*Exception `json:"exceptions"`
	// Reports holds the generated periodic compliance reports
	// (backlog F25), keyed by report ID; at most
	// report.MaxStoredReports are retained.
	Reports map[string]*report.Report `json:"reports"`
	// SemanticReview holds the semantic-review policy and risk
	// sample library (backlog F28). Nil means never configured:
	// the gateway falls back to the built-in defaults
	// (semreview.DefaultConfig) instead of an empty library.
	SemanticReview *SemanticReviewConfig `json:"semantic_review,omitempty"`
	// Injection holds the prompt-injection policy (backlog F39).
	// Nil means never configured: the gateway falls back to the
	// built-in defaults (inject.DefaultConfig).
	Injection *InjectionConfig `json:"injection,omitempty"`
	// AutoRoute holds the smart-routing policy and complexity
	// sample library (backlog F30). Nil means never configured:
	// the gateway falls back to the built-in defaults
	// (autorouter.DefaultConfig) instead of an empty library.
	AutoRoute *AutoRouteConfig `json:"auto_route,omitempty"`
	// Onboarding holds the first-run delivery state (backlog F34).
	// Nil on snapshots written before F34 means "never onboarded".
	Onboarding *OnboardingState `json:"onboarding,omitempty"`
	// DLP holds the managed DLP word lists (backlog F35). Nil means
	// neither list has ever been managed from the console: the
	// gateway keeps the boot lists (env vars + template words).
	// Once a list is managed, that list's stored copy is the source
	// of truth across restarts; env vars remain the fresh-install
	// default only.
	DLP *DLPWordLists `json:"dlp_words,omitempty"`
	// Backup holds the object-storage backup configuration (backlog
	// F27 phase 3 B1). Nil means never configured from the console:
	// the server falls back to AGENTGATE_BACKUP_S3_* environment
	// variables.
	Backup *BackupConfig `json:"backup,omitempty"`
}

// ShadowDismissal records an admin marking one unmanaged
// shadow-AI detection as a false positive (backlog F43 slice 2).
// The snapshot fields (username, department, agent name) are
// copied at dismissal time so the dismissed list still renders
// if the terminal record changes; Reason is the admin's own note
// (never a detection path or file content). By/At record who
// judged it and when, so a later admin can review and restore.
type ShadowDismissal struct {
	TerminalID string    `json:"terminal_id"`
	AgentID    string    `json:"agent_id"`
	AgentName  string    `json:"agent_name"`
	Username   string    `json:"username"`
	Department string    `json:"department"`
	By         string    `json:"by"`
	At         time.Time `json:"at"`
	Reason     string    `json:"reason,omitempty"`
}

// ShadowDismissalKey is the map key for ShadowDismissals: the
// terminal the detection was seen on plus the detected agent.
func ShadowDismissalKey(terminalID, agentID string) string {
	return terminalID + "/" + agentID
}

// DLPWordLists is the console-managed state of the two DLP word
// lists (backlog F35): banned words (block the call) and custom
// words (enterprise-sensitive, treated as confidential). Each list
// is nil until first managed — the page initialises it from the
// live gateway lists on the first write, so words that came from
// env vars or an industry template are preserved, not dropped.
// ManualBanned / ManualCustom record which words the page itself
// added, so the console can show each word's origin (env /
// template / manual) without the API needing the boot env values.
type DLPWordLists struct {
	Banned       []string `json:"banned,omitempty"`
	Custom       []string `json:"custom,omitempty"`
	ManualBanned []string `json:"manual_banned,omitempty"`
	ManualCustom []string `json:"manual_custom,omitempty"`
}

// Effective returns the lists the gateway should enforce: the
// managed copy when present, otherwise the given boot lists. The
// returned slices are copies, sorted for determinism.
func (d *DLPWordLists) Effective(bootBanned, bootCustom []string) (banned, custom []string) {
	banned = bootBanned
	custom = bootCustom
	if d != nil {
		if d.Banned != nil {
			banned = d.Banned
		}
		if d.Custom != nil {
			custom = d.Custom
		}
	}
	return sortedCopy(banned), sortedCopy(custom)
}

// EnsureFrom initialises any unmanaged list from the live gateway
// lists, so the first console edit starts from what is actually
// enforced (env + template words included). Already-managed lists
// are left alone.
func (d *DLPWordLists) EnsureFrom(liveBanned, liveCustom []string) {
	if d.Banned == nil {
		d.Banned = sortedCopy(liveBanned)
	}
	if d.Custom == nil {
		d.Custom = sortedCopy(liveCustom)
	}
}

func sortedCopy(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

// BackupConfig is the object-storage backup configuration (backlog
// F27 phase 3 B1). SecretEnc holds the S3 secret key encrypted with
// the master key (AES-GCM, see package secretbox); it is persisted
// (like Webhook.SecretEnc) and never returned by the API — only
// SecretMasked is displayed. AccessKey is an identifier (like
// OrgProvider.AppKey), not a secret, and is stored in plaintext.
type BackupConfig struct {
	Endpoint           string            `json:"endpoint"`
	Bucket             string            `json:"bucket"`
	Region             string            `json:"region,omitempty"`
	AccessKey          string            `json:"access_key"`
	SecretEnc          string            `json:"secret_enc,omitempty"`
	SecretMasked       string            `json:"secret_masked,omitempty"`
	StateIntervalHours int               `json:"state_interval_hours,omitempty"`
	StateRetentionDays int               `json:"state_retention_days,omitempty"`
	AuditRetentionDays int               `json:"audit_retention_days,omitempty"`
	LastRun            *BackupRunSummary `json:"last_run,omitempty"`
}

// BackupRunSummary is the outcome of one backup cycle, persisted so
// the console can show backup health across restarts. Error holds an
// error class only (e.g. "s3_unreachable"), never a secret or URL.
type BackupRunSummary struct {
	StartedAt     time.Time `json:"started_at"`
	FinishedAt    time.Time `json:"finished_at"`
	StateUploaded bool      `json:"state_uploaded"`
	StateKey      string    `json:"state_key,omitempty"`
	AuditUploaded int       `json:"audit_uploaded"`
	AuditSkipped  int       `json:"audit_skipped"`
	Pruned        int       `json:"pruned"`
	Error         string    `json:"error,omitempty"`
}

// OrgProvider is one third-party directory (org sync) configuration
// (backlog F21). SecretEnc holds the app secret / corp secret
// encrypted with the master key (json:"-": it never leaves the
// store file in plaintext and is never returned by the API);
// SecretMasked is the display form.
type OrgProvider struct {
	ID             string    `json:"id"`
	Provider       string    `json:"provider"` // dingtalk | feishu | wecom
	Name           string    `json:"name"`
	CorpID         string    `json:"corp_id"`
	AppKey         string    `json:"app_key"`
	SecretEnc      string    `json:"-"`
	SecretMasked   string    `json:"secret_masked"`
	BaseURL        string    `json:"base_url,omitempty"`
	Enabled        bool      `json:"enabled"`
	AutoCreate     bool      `json:"auto_create"`
	DisableMissing bool      `json:"disable_missing"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
	// LastSync is the result of the most recent sync run, if any.
	LastSync *OrgSyncResult `json:"last_sync,omitempty"`
}

// OrgSyncResult is the outcome of one org sync run (backlog F21).
// Lists hold usernames (never emails, phone numbers or secrets);
// the audit event for a run records counts only.
type OrgSyncResult struct {
	At         time.Time `json:"at"`
	OK         bool      `json:"ok"`
	Error      string    `json:"error,omitempty"`
	Remote     int       `json:"remote"`
	Created    int       `json:"created"`
	Reconciled int       `json:"reconciled"`
	Linked     int       `json:"linked"`
	Disabled   []string  `json:"disabled"`
	Kept       []string  `json:"kept"`
	Unlinked   []string  `json:"unlinked"`
	Conflicts  []string  `json:"conflicts"`
	Skipped    []string  `json:"skipped"`
}

func newState() *State {
	return &State{
		Users:               map[string]*User{},
		Devices:             map[string]*Device{},
		Tokens:              map[string]*APIToken{},
		DeviceCodes:         map[string]*DeviceCode{},
		Channels:            map[string]*Channel{},
		Skills:              map[string]*Skill{},
		KBDocs:              map[string]*KBDoc{},
		Webhooks:            map[string]*Webhook{},
		Upstreams:           map[string]*UpstreamServer{},
		RESTTools:           map[string]*RESTTool{},
		Prompts:             map[string]*PromptTemplate{},
		Budgets:             map[string]*DepartmentBudget{},
		KBFolderSources:     map[string]*KBFolderSource{},
		AttestationPolicies: map[string]*attest.Policy{},
		PluginPolicies:      map[string]*pluginpol.PluginPolicy{},
		EgressPolicy:        &egress.Policy{Enabled: true},
		Packages:            map[string]*distrib.Package{},
		PackageUploads:      map[string]*distrib.Upload{},
		OrgProviders:        map[string]*OrgProvider{},
		KnowledgePackages:   map[string]*KnowledgePackage{},
		Terminals:           map[string]*terminal.Terminal{},
		Exceptions:          map[string]*Exception{},
		Reports:             map[string]*report.Report{},
	}
}

// Store is a concurrency-safe store with JSON snapshot persistence.
type Store struct {
	mu   sync.RWMutex
	path string
	st   *State
	// lastSaveErr is the error from the most recent Save, or nil when
	// the last save reached disk. API callers ignore Save errors, so
	// without this a full disk looked healthy; /readyz (backlog F27)
	// reads it to drain a node whose state is unwritable. Guarded by
	// its own mutex because Save only holds mu for reading.
	errMu       sync.Mutex
	lastSaveErr error
	// syncWrites, when true, fsyncs the snapshot file before the
	// atomic rename and fsyncs the directory afterwards, so a hard
	// power loss cannot lose the last completed save (backlog F27
	// phase 2, AGENTGATE_FSYNC=1). Default off; see audit.Log.SetSync.
	syncWrites bool
}

func New(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "state.json"), st: newState()}
	if b, err := os.ReadFile(s.path); err == nil {
		var st State
		if err := json.Unmarshal(b, &st); err != nil {
			return nil, fmt.Errorf("load state: %w", err)
		}
		// Fill any maps added in newer versions.
		if st.Users == nil {
			st.Users = map[string]*User{}
		}
		if st.Devices == nil {
			st.Devices = map[string]*Device{}
		}
		if st.Tokens == nil {
			st.Tokens = map[string]*APIToken{}
		}
		if st.DeviceCodes == nil {
			st.DeviceCodes = map[string]*DeviceCode{}
		}
		if st.Channels == nil {
			st.Channels = map[string]*Channel{}
		}
		if st.Skills == nil {
			st.Skills = map[string]*Skill{}
		}
		if st.KBDocs == nil {
			st.KBDocs = map[string]*KBDoc{}
		}
		if st.Webhooks == nil {
			st.Webhooks = map[string]*Webhook{}
		}
		if st.Upstreams == nil {
			st.Upstreams = map[string]*UpstreamServer{}
		}
		if st.RESTTools == nil {
			st.RESTTools = map[string]*RESTTool{}
		}
		if st.Prompts == nil {
			st.Prompts = map[string]*PromptTemplate{}
		}
		if st.Budgets == nil {
			st.Budgets = map[string]*DepartmentBudget{}
		}
		if st.KBFolderSources == nil {
			st.KBFolderSources = map[string]*KBFolderSource{}
		}
		if st.AttestationPolicies == nil {
			st.AttestationPolicies = map[string]*attest.Policy{}
		}
		if st.PluginPolicies == nil {
			st.PluginPolicies = map[string]*pluginpol.PluginPolicy{}
		}
		if st.Packages == nil {
			st.Packages = map[string]*distrib.Package{}
		}
		if st.PackageUploads == nil {
			st.PackageUploads = map[string]*distrib.Upload{}
		}
		if st.OrgProviders == nil {
			st.OrgProviders = map[string]*OrgProvider{}
		}
		if st.KnowledgePackages == nil {
			st.KnowledgePackages = map[string]*KnowledgePackage{}
		}
		if st.Terminals == nil {
			st.Terminals = map[string]*terminal.Terminal{}
		}
		if st.Exceptions == nil {
			st.Exceptions = map[string]*Exception{}
		}
		if st.Reports == nil {
			st.Reports = map[string]*report.Report{}
		}
		s.st = &st
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return s, nil
}

// SetSync enables or disables durable saves. With sync on, Save
// fsyncs the temp file before renaming it over state.json and fsyncs
// the directory afterwards, so the rename itself survives a hard power
// loss. Off by default (see audit.Log.SetSync for the trade-off).
func (s *Store) SetSync(on bool) {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	s.syncWrites = on
}

func (s *Store) syncEnabled() bool {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.syncWrites
}

// syncDir fsyncs a directory, which is what makes a rename inside it
// durable across a hard power loss. A failed directory sync is a
// failed save when durable writes were requested — silently ignoring
// it would pretend durability that is not there.
func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	return d.Sync()
}

// Save persists a snapshot. Callers invoke it after mutations.
func (s *Store) Save() error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	b, err := json.MarshalIndent(s.st, "", "  ")
	if err != nil {
		s.setSaveError(err)
		return err
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		s.setSaveError(err)
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		s.setSaveError(err)
		return err
	}
	if s.syncEnabled() {
		if err := f.Sync(); err != nil {
			_ = f.Close()
			_ = os.Remove(tmp)
			s.setSaveError(err)
			return err
		}
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		s.setSaveError(err)
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		s.setSaveError(err)
		return err
	}
	if s.syncEnabled() {
		if err := syncDir(filepath.Dir(s.path)); err != nil {
			s.setSaveError(err)
			return err
		}
	}
	s.setSaveError(nil)
	return nil
}

// SnapshotBytes returns the state exactly as Save would write it
// (same JSON), without touching disk. The backup runner (backlog F27
// phase 3 B1) snapshots the live state this way, so an hourly upload
// never reads a stale on-disk copy when a mutation has not been
// saved yet.
func (s *Store) SnapshotBytes() ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return json.MarshalIndent(s.st, "", "  ")
}

func (s *Store) setSaveError(err error) {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	s.lastSaveErr = err
}

// LastSaveError returns the error from the most recent Save, or nil
// when the last save reached disk.
func (s *Store) LastSaveError() error {
	s.errMu.Lock()
	defer s.errMu.Unlock()
	return s.lastSaveErr
}

// PluginActionFor returns the F38 plugin disposition currently in
// force for the terminal of (userID, agentType) — "" when the
// terminal has none (no record, or a clean latest heartbeat). The
// gateway and MCP server call it on every request, so a disposition
// bites (and lifts on remediation) without waiting for the next
// login.
func (s *Store) PluginActionFor(userID, agentType string) string {
	var action string
	s.Read(func(st *State) {
		for _, t := range st.Terminals {
			if t.UserID == userID && t.AgentType == agentType {
				action = t.PluginAction
				break
			}
		}
	})
	return action
}

// ConfigActionFor returns the F40 slice 2 config-baseline
// disposition currently in force for the terminal of (userID,
// agentType) — "" when the terminal has none (no record, or a
// clean latest heartbeat). The gateway and MCP server call it on
// every request, so a disposition bites (and lifts on remediation)
// without waiting for the next login. It is the exact parallel of
// PluginActionFor, with the same rung names.
func (s *Store) ConfigActionFor(userID, agentType string) string {
	var action string
	s.Read(func(st *State) {
		for _, t := range st.Terminals {
			if t.UserID == userID && t.AgentType == agentType {
				action = t.ConfigAction
				break
			}
		}
	})
	return action
}

// EgressActionFor returns the F45 slice 3 egress disposition
// currently in force for the terminal of (userID, agentType) —
// "" when the terminal has none (no record, or a clean latest
// heartbeat). The same live-read contract as PluginActionFor /
// ConfigActionFor: the gateway and MCP server call it on every
// request, so the disposition bites (and lifts on remediation)
// without waiting for the next login.
func (s *Store) EgressActionFor(userID, agentType string) string {
	var action string
	s.Read(func(st *State) {
		for _, t := range st.Terminals {
			if t.UserID == userID && t.AgentType == agentType {
				action = t.EgressAction
				break
			}
		}
	})
	return action
}

// WithLock runs fn with exclusive access to the state.
func (s *Store) WithLock(fn func(*State)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(s.st)
}

// Read runs fn with shared access to the state.
func (s *Store) Read(fn func(*State)) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	fn(s.st)
}

// NewID returns a random hex ID with a prefix.
func NewID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "_" + hex.EncodeToString(b[:])
}

// NewSecret returns a random token string with a prefix.
func NewSecret(prefix string) string {
	var b [24]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}
