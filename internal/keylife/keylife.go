// Package keylife evaluates API-key expiry state (backlog F44): how
// close a key is to its expiry date and which reminder level is due.
// It is pure and clock-injectable — callers pass now explicitly, so
// tests can pin the clock. It never touches the store, the audit log
// or the network; the API layer maps store.ChannelKey values into
// KeyRef, applies the returned reminders, and persists the dedup
// state (ReminderLevel) itself.
//
// Borrowing note (firsthand sources, checked 2026-12-01): LiteLLM
// virtual keys carry a `duration` expiry set at creation, and
// `/key/regenerate` takes a `grace_period` so old and new values work
// side by side during a planned cutover (docs.litellm.ai / LiteLLM
// key-management docs). AgentGate's channel keys are the upstream
// vendor's keys, so the gateway cannot regenerate them — the same two
// ideas land here as "expiry date + graded reminders" in this slice
// and "add the new key first, keep both enabled during a parallel
// window" as the rotation flow in a later slice.
package keylife

import (
	"math"
	"time"
)

// Status is how close a key is to expiry, for display in the key
// asset view.
type Status string

const (
	StatusNone    Status = "none"    // no expiry date set
	StatusOK      Status = "ok"      // more than 30 days left
	StatusSoon    Status = "soon"    // 30 days or fewer left
	StatusUrgent  Status = "urgent"  // 7 days or fewer left
	StatusExpired Status = "expired" // past its expiry date
)

// Reminder levels, in increasing urgency. A level is reminded at most
// once per key: the highest level reminded so far is stored on the key
// (ChannelKey.ReminderLevel) and a new reminder only fires when the
// due level outranks it, so a restart or a repeated sweep never
// re-alerts the same level.
const (
	Level30d     = "30d"
	Level7d      = "7d"
	Level1d      = "1d"
	LevelExpired = "expired"
)

var levelRank = map[string]int{"": 0, Level30d: 1, Level7d: 2, Level1d: 3, LevelExpired: 4}

// DueLevel returns the reminder level due at now, or "" when no
// reminder is due (no expiry date, or more than 30 days left).
func DueLevel(expiresAt *time.Time, now time.Time) string {
	if expiresAt == nil {
		return ""
	}
	left := expiresAt.Sub(now)
	switch {
	case left <= 0:
		return LevelExpired
	case left <= 24*time.Hour:
		return Level1d
	case left <= 7*24*time.Hour:
		return Level7d
	case left <= 30*24*time.Hour:
		return Level30d
	default:
		return ""
	}
}

// ShouldRemind reports whether the due level must be reminded given
// the highest level already reminded for this key.
func ShouldRemind(lastLevel, due string) bool {
	if due == "" {
		return false
	}
	return levelRank[due] > levelRank[lastLevel]
}

// StatusFor classifies a key at now for display.
func StatusFor(expiresAt *time.Time, now time.Time) Status {
	if expiresAt == nil {
		return StatusNone
	}
	left := expiresAt.Sub(now)
	switch {
	case left <= 0:
		return StatusExpired
	case left <= 7*24*time.Hour:
		return StatusUrgent
	case left <= 30*24*time.Hour:
		return StatusSoon
	default:
		return StatusOK
	}
}

// DaysLeft returns whole days until expiry, rounded up (a key
// expiring in 5 days 12 hours reads as 6 days left); negative once
// expired. Zero when no expiry date is set.
func DaysLeft(expiresAt *time.Time, now time.Time) int {
	if expiresAt == nil {
		return 0
	}
	return int(math.Ceil(expiresAt.Sub(now).Hours() / 24))
}

// KeyRef is the expiry-relevant slice of one stored key.
type KeyRef struct {
	ChannelID     string
	ChannelName   string
	Index         int
	Masked        string
	ExpiresAt     *time.Time
	ReminderLevel string
}

// Reminder is one due reminder: the key, the level now due, and the
// display values for the audit event.
type Reminder struct {
	KeyRef
	Level    string
	DaysLeft int
	Status   Status
}

// Check returns the reminders due at now for keys that have not been
// reminded at this level (or a higher one) yet.
func Check(keys []KeyRef, now time.Time) []Reminder {
	var out []Reminder
	for _, k := range keys {
		due := DueLevel(k.ExpiresAt, now)
		if !ShouldRemind(k.ReminderLevel, due) {
			continue
		}
		out = append(out, Reminder{KeyRef: k, Level: due,
			DaysLeft: DaysLeft(k.ExpiresAt, now), Status: StatusFor(k.ExpiresAt, now)})
	}
	return out
}
