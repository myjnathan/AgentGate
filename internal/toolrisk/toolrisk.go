// Package toolrisk implements tool risk grading and the high-risk
// call confirmation flow (backlog F41): every tool declares an
// action risk (readonly / write / external / exec), a policy matrix
// maps risk x agent tier x argument data level (escalated one step
// for injection-suspect sessions, backlog F39) to allow / deny /
// confirm, and a confirm decision suspends the call until an admin
// approves it in the pending queue. An approval authorizes exactly
// one execution of the bound call; the caller retries the same call
// with the confirmation id in the X-AgentGate-Confirmation header
// and the record is consumed on use.
//
// The confirmation store is in-memory only (like the injection
// suspicion tracker): a restart drops pending and approved-but-unused
// confirmations, and the agent must trigger a fresh confirmation.
// Records hold a SHA-256 fingerprint of the arguments, never the
// arguments themselves.
package toolrisk

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/myjnathan/agentgate/internal/store"
)

// Risk is the action risk of one tool.
type Risk string

const (
	// RiskReadOnly reads state and changes nothing.
	RiskReadOnly Risk = "readonly"
	// RiskWrite changes business state.
	RiskWrite Risk = "write"
	// RiskExternal sends data out of the system (mail, IM, publish).
	RiskExternal Risk = "external"
	// RiskExec runs commands or code.
	RiskExec Risk = "exec"
)

// DefaultRisk is the strict default for a tool whose risk was never
// declared (backlog F41): assume it writes.
const DefaultRisk = RiskWrite

// ParseRisk validates a declared risk. An empty string means
// "undeclared" and yields the strict default; any other unknown
// value is an error.
func ParseRisk(s string) (Risk, error) {
	switch Risk(s) {
	case "":
		return DefaultRisk, nil
	case RiskReadOnly, RiskWrite, RiskExternal, RiskExec:
		return Risk(s), nil
	default:
		return "", fmt.Errorf("risk must be readonly, write, external or exec")
	}
}

// Decision is the outcome of the policy matrix.
type Decision string

const (
	// DecisionAllow executes the call.
	DecisionAllow Decision = "allow"
	// DecisionDeny refuses the call.
	DecisionDeny Decision = "deny"
	// DecisionConfirm suspends the call until an admin approves it.
	DecisionConfirm Decision = "confirm"
)

// Evaluate applies the F41 policy matrix: risk x agent tier x
// argument data level, escalated one step when the caller's session
// is injection-suspect (backlog F39). Read-only tools always allow:
// reading moves no data anywhere, and the data-level gates on the
// result still apply; the exfiltration path is an action, and actions
// escalate.
func Evaluate(risk Risk, tier store.Tier, level store.DataLevel, suspect bool) Decision {
	var d Decision
	switch risk {
	case RiskReadOnly:
		d = DecisionAllow
	case RiskWrite:
		// A managed write of internal-or-lower arguments is
		// routine; a BYOA write, or a managed write carrying
		// confidential-or-higher arguments, needs a human.
		if tier == store.TierManaged && level < store.LevelConfidential {
			d = DecisionAllow
		} else {
			d = DecisionConfirm
		}
	case RiskExternal:
		// Sending data out is never routine for BYOA.
		if tier == store.TierManaged {
			d = DecisionConfirm
		} else {
			d = DecisionDeny
		}
	case RiskExec:
		if tier == store.TierManaged {
			d = DecisionConfirm
		} else {
			d = DecisionDeny
		}
	default:
		// Unknown risk values (e.g. stored before validation
		// existed) fail closed as a write.
		return Evaluate(RiskWrite, tier, level, suspect)
	}
	if suspect && risk != RiskReadOnly {
		switch d {
		case DecisionAllow:
			d = DecisionConfirm
		case DecisionConfirm:
			d = DecisionDeny
		}
	}
	return d
}

// FingerprintArgs is the binding between a confirmation and the call
// it authorizes: the SHA-256 of the canonical argument JSON. Only
// the fingerprint is stored, never the arguments.
func FingerprintArgs(args map[string]any) string {
	b, _ := json.Marshal(args)
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}

// Confirmation statuses.
const (
	StatusPending  = "pending"
	StatusApproved = "approved"
	StatusDenied   = "denied"
	StatusUsed     = "used"
	// StatusExpired is assigned lazily when a pending or approved
	// record is read after its expiry; nothing is scheduled to
	// flip it.
	StatusExpired = "expired"
)

// DefaultTTL bounds how long a confirmation waits for a decision:
// a confirmation is a short-lived hold, not a standing permission.
const DefaultTTL = 5 * time.Minute

// Confirmation is one suspended high-risk call.
type Confirmation struct {
	ID              string     `json:"id"`
	Tool            string     `json:"tool"`
	TokenID         string     `json:"-"`
	Actor           string     `json:"actor"`
	Risk            Risk       `json:"risk"`
	ArgsFingerprint string     `json:"args_fingerprint"`
	Status          string     `json:"status"`
	CreatedAt       time.Time  `json:"created_at"`
	ExpiresAt       time.Time  `json:"expires_at"`
	DecidedBy       string     `json:"decided_by,omitempty"`
	DecidedAt       *time.Time `json:"decided_at,omitempty"`
}

// Confirmations is the in-memory pending-confirmation store.
type Confirmations struct {
	mu    sync.Mutex
	items map[string]*Confirmation
	ttl   time.Duration
}

// New returns a store with the given TTL (<=0 means DefaultTTL).
func New(ttl time.Duration) *Confirmations {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	return &Confirmations{items: map[string]*Confirmation{}, ttl: ttl}
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		// rand.Read from crypto/rand only fails on a broken OS
		// RNG; fall back to a time-based id rather than fail the
		// call. Collisions are still near-impossible (16 bytes).
		return fmt.Sprintf("tc_%d", time.Now().UnixNano())
	}
	return "tc_" + hex.EncodeToString(b[:])
}

// expireLocked flips a pending or approved record whose TTL passed
// to expired. Callers must hold c.mu.
func (c *Confirmations) expireLocked(rec *Confirmation, now time.Time) {
	if (rec.Status == StatusPending || rec.Status == StatusApproved) && now.After(rec.ExpiresAt) {
		rec.Status = StatusExpired
	}
}

func (c *Confirmations) copy(rec *Confirmation) *Confirmation {
	cp := *rec
	return &cp
}

// CreateOrReuse returns the pending confirmation for this exact call
// (same tool, token and argument fingerprint, still within TTL) or
// creates a fresh one. The second return reports whether a new
// record was created. Re-issuing the same call while it waits never
// duplicates the queue entry.
func (c *Confirmations) CreateOrReuse(tool, tokenID, actor string, risk Risk, fingerprint string) (*Confirmation, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	for _, rec := range c.items {
		c.expireLocked(rec, now)
		if rec.Status == StatusPending && rec.Tool == tool && rec.TokenID == tokenID &&
			rec.ArgsFingerprint == fingerprint {
			return c.copy(rec), false
		}
	}
	rec := &Confirmation{
		ID: newID(), Tool: tool, TokenID: tokenID, Actor: actor, Risk: risk,
		ArgsFingerprint: fingerprint, Status: StatusPending,
		CreatedAt: now, ExpiresAt: now.Add(c.ttl),
	}
	c.items[rec.ID] = rec
	return c.copy(rec), true
}

// Get returns a copy of a confirmation, lazily expiring it first.
func (c *Confirmations) Get(id string) (*Confirmation, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.items[id]
	if !ok {
		return nil, false
	}
	c.expireLocked(rec, time.Now())
	return c.copy(rec), true
}

// List returns copies of all confirmations, lazily expiring them
// first. Order is by creation time, oldest first.
func (c *Confirmations) List() []*Confirmation {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	out := make([]*Confirmation, 0, len(c.items))
	for _, rec := range c.items {
		c.expireLocked(rec, now)
		out = append(out, c.copy(rec))
	}
	// Deterministic order for the admin queue: oldest first.
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out
}

// Approve moves a pending confirmation to approved. Only a pending
// record can be approved.
func (c *Confirmations) Approve(id, by string) (*Confirmation, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.items[id]
	if !ok {
		return nil, false
	}
	c.expireLocked(rec, time.Now())
	if rec.Status != StatusPending {
		return nil, false
	}
	now := time.Now()
	rec.Status = StatusApproved
	rec.DecidedBy = by
	rec.DecidedAt = &now
	return c.copy(rec), true
}

// Deny moves a pending confirmation to denied. Only a pending
// record can be denied.
func (c *Confirmations) Deny(id, by string) (*Confirmation, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.items[id]
	if !ok {
		return nil, false
	}
	c.expireLocked(rec, time.Now())
	if rec.Status != StatusPending {
		return nil, false
	}
	now := time.Now()
	rec.Status = StatusDenied
	rec.DecidedBy = by
	rec.DecidedAt = &now
	return c.copy(rec), true
}

// Consume authorizes exactly one execution of the bound call: the
// record must be approved, unexpired, and bound to the same tool,
// token and argument fingerprint. On success the record is marked
// used and can never authorize a second call.
func (c *Confirmations) Consume(id, tool, tokenID, fingerprint string) (*Confirmation, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	rec, ok := c.items[id]
	if !ok {
		return nil, false
	}
	c.expireLocked(rec, time.Now())
	if rec.Status != StatusApproved {
		return nil, false
	}
	if rec.Tool != tool || rec.TokenID != tokenID || rec.ArgsFingerprint != fingerprint {
		return nil, false
	}
	rec.Status = StatusUsed
	return c.copy(rec), true
}

// ErrNotPending is returned when a decision endpoint targets a
// record that is not pending.
var ErrNotPending = errors.New("confirmation not found or not pending")
