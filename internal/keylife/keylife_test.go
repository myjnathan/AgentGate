package keylife_test

import (
	"testing"
	"time"

	"github.com/myjnathan/agentgate/internal/keylife"
)

func ptr(t time.Time) *time.Time { return &t }

func TestStatusFor(t *testing.T) {
	now := time.Date(2026, 12, 1, 7, 30, 0, 0, time.UTC)
	cases := []struct {
		name string
		exp  *time.Time
		want keylife.Status
	}{
		{"no expiry", nil, keylife.StatusNone},
		{"90 days", ptr(now.Add(90 * 24 * time.Hour)), keylife.StatusOK},
		{"31 days", ptr(now.Add(31 * 24 * time.Hour)), keylife.StatusOK},
		{"30 days", ptr(now.Add(30 * 24 * time.Hour)), keylife.StatusSoon},
		{"8 days", ptr(now.Add(8 * 24 * time.Hour)), keylife.StatusSoon},
		{"7 days", ptr(now.Add(7 * 24 * time.Hour)), keylife.StatusUrgent},
		{"1 hour", ptr(now.Add(time.Hour)), keylife.StatusUrgent},
		{"now", ptr(now), keylife.StatusExpired},
		{"past", ptr(now.Add(-time.Hour)), keylife.StatusExpired},
	}
	for _, c := range cases {
		if got := keylife.StatusFor(c.exp, now); got != c.want {
			t.Errorf("%s: StatusFor = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestDueLevel(t *testing.T) {
	now := time.Date(2026, 12, 1, 7, 30, 0, 0, time.UTC)
	cases := []struct {
		name string
		exp  *time.Time
		want string
	}{
		{"no expiry", nil, ""},
		{"90 days", ptr(now.Add(90 * 24 * time.Hour)), ""},
		{"31 days", ptr(now.Add(31 * 24 * time.Hour)), ""},
		{"30 days", ptr(now.Add(30 * 24 * time.Hour)), keylife.Level30d},
		{"8 days", ptr(now.Add(8 * 24 * time.Hour)), keylife.Level30d},
		{"7 days", ptr(now.Add(7 * 24 * time.Hour)), keylife.Level7d},
		{"25 hours", ptr(now.Add(25 * time.Hour)), keylife.Level7d},
		{"24 hours", ptr(now.Add(24 * time.Hour)), keylife.Level1d},
		{"1 hour", ptr(now.Add(time.Hour)), keylife.Level1d},
		{"now", ptr(now), keylife.LevelExpired},
		{"past", ptr(now.Add(-time.Hour)), keylife.LevelExpired},
	}
	for _, c := range cases {
		if got := keylife.DueLevel(c.exp, now); got != c.want {
			t.Errorf("%s: DueLevel = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestShouldRemind(t *testing.T) {
	cases := []struct {
		last, due string
		want      bool
	}{
		{"", keylife.Level30d, true},
		{keylife.Level30d, keylife.Level30d, false}, // same level: no repeat
		{keylife.Level30d, keylife.Level7d, true},   // escalation reminds again
		{keylife.Level7d, keylife.Level30d, false},  // never de-escalates
		{keylife.Level1d, keylife.LevelExpired, true},
		{keylife.LevelExpired, keylife.LevelExpired, false},
		{"", "", false},
		{keylife.Level30d, "", false},
	}
	for _, c := range cases {
		if got := keylife.ShouldRemind(c.last, c.due); got != c.want {
			t.Errorf("ShouldRemind(%q, %q) = %v, want %v", c.last, c.due, got, c.want)
		}
	}
}

func TestDaysLeft(t *testing.T) {
	now := time.Date(2026, 12, 1, 7, 30, 0, 0, time.UTC)
	if got := keylife.DaysLeft(nil, now); got != 0 {
		t.Errorf("no expiry: DaysLeft = %d, want 0", got)
	}
	// 5 days 12 hours rounds up to 6.
	if got := keylife.DaysLeft(ptr(now.Add(5*24*time.Hour+12*time.Hour)), now); got != 6 {
		t.Errorf("5.5 days: DaysLeft = %d, want 6", got)
	}
	// Exactly 5 days reads as 5.
	if got := keylife.DaysLeft(ptr(now.Add(5*24*time.Hour)), now); got != 5 {
		t.Errorf("5 days: DaysLeft = %d, want 5", got)
	}
	// Expired by 12 hours reads as -0 -> 0? Ceil(-0.5) = 0; past by
	// 36 hours reads as -1.
	if got := keylife.DaysLeft(ptr(now.Add(-36*time.Hour)), now); got != -1 {
		t.Errorf("-36h: DaysLeft = %d, want -1", got)
	}
}

func TestCheck(t *testing.T) {
	now := time.Date(2026, 12, 1, 7, 30, 0, 0, time.UTC)
	exp5 := now.Add(5 * 24 * time.Hour)
	exp40 := now.Add(40 * 24 * time.Hour)
	expPast := now.Add(-24 * time.Hour)
	keys := []keylife.KeyRef{
		{ChannelID: "ch_a", ChannelName: "a", Index: 0, Masked: "…1111", ExpiresAt: &exp5},
		{ChannelID: "ch_a", ChannelName: "a", Index: 1, Masked: "…2222", ExpiresAt: &exp40},
		{ChannelID: "ch_b", ChannelName: "b", Index: 0, Masked: "…3333", ExpiresAt: &expPast, ReminderLevel: keylife.LevelExpired},
		{ChannelID: "ch_b", ChannelName: "b", Index: 1, Masked: "…4444"}, // no expiry
	}
	got := keylife.Check(keys, now)
	if len(got) != 1 {
		t.Fatalf("Check returned %d reminders, want 1", len(got))
	}
	r := got[0]
	if r.ChannelID != "ch_a" || r.Index != 0 || r.Level != keylife.Level7d || r.DaysLeft != 5 || r.Status != keylife.StatusUrgent {
		t.Errorf("reminder = %+v, want ch_a/0 7d 5 urgent", r)
	}
	// After reminding at 7d, the same sweep is quiet; escalation to
	// 1d reminds again.
	keys[0].ReminderLevel = keylife.Level7d
	if got := keylife.Check(keys, now); len(got) != 0 {
		t.Errorf("re-sweep after 7d reminder: %d reminders, want 0", len(got))
	}
	later := now.Add(4 * 24 * time.Hour)
	if got := keylife.Check(keys, later); len(got) != 1 || got[0].Level != keylife.Level1d {
		t.Errorf("sweep at 1d left: %+v, want one 1d reminder", got)
	}
}
