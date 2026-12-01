package toolrisk_test

import (
	"testing"
	"time"

	"github.com/myjnathan/agentgate/internal/store"
	"github.com/myjnathan/agentgate/internal/toolrisk"
)

func TestParseRisk(t *testing.T) {
	if r, err := toolrisk.ParseRisk(""); err != nil || r != toolrisk.RiskWrite {
		t.Fatalf("empty risk: got %q, %v, want write, nil", r, err)
	}
	for _, want := range []toolrisk.Risk{toolrisk.RiskReadOnly, toolrisk.RiskWrite, toolrisk.RiskExternal, toolrisk.RiskExec} {
		if r, err := toolrisk.ParseRisk(string(want)); err != nil || r != want {
			t.Fatalf("ParseRisk(%q): got %q, %v", want, r, err)
		}
	}
	if _, err := toolrisk.ParseRisk("delete"); err == nil {
		t.Fatal("ParseRisk(delete): want error")
	}
}

func TestEvaluateMatrix(t *testing.T) {
	// risk x tier x argument level, before suspect escalation.
	cases := []struct {
		risk  toolrisk.Risk
		tier  store.Tier
		level store.DataLevel
		want  toolrisk.Decision
	}{
		{toolrisk.RiskReadOnly, store.TierBYOA, store.LevelPublic, toolrisk.DecisionAllow},
		{toolrisk.RiskReadOnly, store.TierBYOA, store.LevelSecret, toolrisk.DecisionAllow},
		{toolrisk.RiskReadOnly, store.TierManaged, store.LevelSecret, toolrisk.DecisionAllow},
		{toolrisk.RiskWrite, store.TierBYOA, store.LevelInternal, toolrisk.DecisionConfirm},
		{toolrisk.RiskWrite, store.TierBYOA, store.LevelSecret, toolrisk.DecisionConfirm},
		{toolrisk.RiskWrite, store.TierManaged, store.LevelInternal, toolrisk.DecisionAllow},
		{toolrisk.RiskWrite, store.TierManaged, store.LevelConfidential, toolrisk.DecisionConfirm},
		{toolrisk.RiskWrite, store.TierManaged, store.LevelSecret, toolrisk.DecisionConfirm},
		{toolrisk.RiskExternal, store.TierBYOA, store.LevelPublic, toolrisk.DecisionDeny},
		{toolrisk.RiskExternal, store.TierManaged, store.LevelInternal, toolrisk.DecisionConfirm},
		{toolrisk.RiskExternal, store.TierManaged, store.LevelSecret, toolrisk.DecisionConfirm},
		{toolrisk.RiskExec, store.TierBYOA, store.LevelPublic, toolrisk.DecisionDeny},
		{toolrisk.RiskExec, store.TierManaged, store.LevelInternal, toolrisk.DecisionConfirm},
		{toolrisk.RiskExec, store.TierManaged, store.LevelSecret, toolrisk.DecisionConfirm},
		// An unrecognized stored value fails closed as a write.
		{"delete", store.TierManaged, store.LevelInternal, toolrisk.DecisionAllow},
		{"delete", store.TierBYOA, store.LevelInternal, toolrisk.DecisionConfirm},
	}
	for _, tc := range cases {
		if got := toolrisk.Evaluate(tc.risk, tc.tier, tc.level, false); got != tc.want {
			t.Errorf("Evaluate(%s, %s, %s, suspect=false): got %s, want %s",
				tc.risk, tc.tier, tc.level, got, tc.want)
		}
	}
}

func TestEvaluateSuspectEscalation(t *testing.T) {
	// A suspect session escalates non-readonly decisions one step;
	// reads are unaffected (the exfiltration path is an action).
	cases := []struct {
		risk toolrisk.Risk
		tier store.Tier
		want toolrisk.Decision
	}{
		{toolrisk.RiskReadOnly, store.TierManaged, toolrisk.DecisionAllow},
		{toolrisk.RiskReadOnly, store.TierBYOA, toolrisk.DecisionAllow},
		// Managed write of internal args: allow -> confirm.
		{toolrisk.RiskWrite, store.TierManaged, toolrisk.DecisionConfirm},
		// BYOA write: confirm -> deny.
		{toolrisk.RiskWrite, store.TierBYOA, toolrisk.DecisionDeny},
		// Managed external/exec: confirm -> deny.
		{toolrisk.RiskExternal, store.TierManaged, toolrisk.DecisionDeny},
		{toolrisk.RiskExec, store.TierManaged, toolrisk.DecisionDeny},
		// BYOA external/exec: deny stays deny.
		{toolrisk.RiskExternal, store.TierBYOA, toolrisk.DecisionDeny},
		{toolrisk.RiskExec, store.TierBYOA, toolrisk.DecisionDeny},
	}
	for _, tc := range cases {
		if got := toolrisk.Evaluate(tc.risk, tc.tier, store.LevelInternal, true); got != tc.want {
			t.Errorf("Evaluate(%s, %s, internal, suspect=true): got %s, want %s",
				tc.risk, tc.tier, got, tc.want)
		}
	}
}

func TestFingerprintArgsStable(t *testing.T) {
	a := map[string]any{"b": 2, "a": "x"}
	b := map[string]any{"a": "x", "b": 2}
	if toolrisk.FingerprintArgs(a) != toolrisk.FingerprintArgs(b) {
		t.Fatal("fingerprint must not depend on map iteration order")
	}
	c := map[string]any{"a": "x", "b": 3}
	if toolrisk.FingerprintArgs(a) == toolrisk.FingerprintArgs(c) {
		t.Fatal("different arguments must have different fingerprints")
	}
	if toolrisk.FingerprintArgs(nil) == "" {
		t.Fatal("nil arguments must still fingerprint")
	}
}

func TestConfirmationsLifecycle(t *testing.T) {
	c := toolrisk.New(0) // default TTL
	fp := toolrisk.FingerprintArgs(map[string]any{"employee_id": "lixiaofeng"})
	rec, created := c.CreateOrReuse("rest.fake_request", "tok1", "chenjing", toolrisk.RiskWrite, fp)
	if !created {
		t.Fatal("first CreateOrReuse: want created")
	}
	if rec.Status != toolrisk.StatusPending {
		t.Fatalf("new confirmation: got %s, want pending", rec.Status)
	}
	if rec.ID == "" || rec.ExpiresAt.IsZero() || !rec.ExpiresAt.After(rec.CreatedAt) {
		t.Fatalf("confirmation missing id/expiry: %+v", rec)
	}
	// Re-issuing the same call reuses the pending record.
	again, created := c.CreateOrReuse("rest.fake_request", "tok1", "chenjing", toolrisk.RiskWrite, fp)
	if created {
		t.Fatal("second CreateOrReuse: want reuse, not created")
	}
	if again.ID != rec.ID {
		t.Fatalf("reuse: got %s, want %s", again.ID, rec.ID)
	}
	// A different fingerprint is a different call.
	other, _ := c.CreateOrReuse("rest.fake_request", "tok1", "chenjing", toolrisk.RiskWrite,
		toolrisk.FingerprintArgs(map[string]any{"employee_id": "other"}))
	if other.ID == rec.ID {
		t.Fatal("different arguments must not reuse the confirmation")
	}
	// Approve, then consume exactly once.
	if _, ok := c.Approve(rec.ID, "admin"); !ok {
		t.Fatal("approve pending: want ok")
	}
	if _, ok := c.Approve(rec.ID, "admin"); ok {
		t.Fatal("second approve: want not ok")
	}
	if _, ok := c.Consume(rec.ID, "rest.fake_request", "tok1", fp); !ok {
		t.Fatal("consume approved: want ok")
	}
	if _, ok := c.Consume(rec.ID, "rest.fake_request", "tok1", fp); ok {
		t.Fatal("second consume: want not ok (exactly once)")
	}
	// A mismatched binding never consumes.
	rec2, _ := c.CreateOrReuse("rest.fake_request", "tok1", "chenjing", toolrisk.RiskWrite, fp)
	if _, ok := c.Approve(rec2.ID, "admin"); !ok {
		t.Fatal("approve rec2: want ok")
	}
	if _, ok := c.Consume(rec2.ID, "rest.fake_request", "tok2", fp); ok {
		t.Fatal("consume with wrong token: want not ok")
	}
	if _, ok := c.Consume(rec2.ID, "rest.other_tool", "tok1", fp); ok {
		t.Fatal("consume with wrong tool: want not ok")
	}
	if _, ok := c.Consume(rec2.ID, "rest.fake_request", "tok1",
		toolrisk.FingerprintArgs(map[string]any{"employee_id": "mallory"})); ok {
		t.Fatal("consume with wrong arguments: want not ok")
	}
	// Deny, then neither approve nor consume works.
	rec3, _ := c.CreateOrReuse("rest.fake_notice", "tok1", "chenjing", toolrisk.RiskExternal, fp)
	if _, ok := c.Deny(rec3.ID, "admin"); !ok {
		t.Fatal("deny pending: want ok")
	}
	if _, ok := c.Approve(rec3.ID, "admin"); ok {
		t.Fatal("approve denied: want not ok")
	}
	if _, ok := c.Consume(rec3.ID, "rest.fake_notice", "tok1", fp); ok {
		t.Fatal("consume denied: want not ok")
	}
}

func TestConfirmationsExpiry(t *testing.T) {
	c := toolrisk.New(2 * time.Millisecond)
	fp := toolrisk.FingerprintArgs(map[string]any{})
	rec, created := c.CreateOrReuse("rest.fake_request", "tok1", "chenjing", toolrisk.RiskWrite, fp)
	if !created {
		t.Fatal("first CreateOrReuse: want created")
	}
	time.Sleep(5 * time.Millisecond)
	if got, ok := c.Get(rec.ID); !ok || got.Status != toolrisk.StatusExpired {
		t.Fatalf("expired read: got %+v, %v, want expired", got, ok)
	}
	if _, ok := c.Approve(rec.ID, "admin"); ok {
		t.Fatal("approve expired: want not ok")
	}
	// An expired pending record does not block a fresh one.
	fresh, created := c.CreateOrReuse("rest.fake_request", "tok1", "chenjing", toolrisk.RiskWrite, fp)
	if !created {
		t.Fatal("expired record must not be reused")
	}
	if fresh.ID == rec.ID {
		t.Fatal("expired record must not be reused")
	}
	// An approval also expires: approve fast, then let it lapse.
	c2 := toolrisk.New(2 * time.Millisecond)
	rec2, _ := c2.CreateOrReuse("rest.fake_request", "tok1", "chenjing", toolrisk.RiskWrite, fp)
	if _, ok := c2.Approve(rec2.ID, "admin"); !ok {
		t.Fatal("approve rec2: want ok")
	}
	time.Sleep(5 * time.Millisecond)
	if _, ok := c2.Consume(rec2.ID, "rest.fake_request", "tok1", fp); ok {
		t.Fatal("consume expired approval: want not ok")
	}
	if got, _ := c2.Get(rec2.ID); got.Status != toolrisk.StatusExpired {
		t.Fatalf("expired approval: got %s, want expired", got.Status)
	}
}

func TestConfirmationsList(t *testing.T) {
	c := toolrisk.New(0)
	fp := toolrisk.FingerprintArgs(map[string]any{})
	a, _ := c.CreateOrReuse("tool.a", "tok1", "u", toolrisk.RiskWrite, fp)
	time.Sleep(time.Millisecond)
	b, _ := c.CreateOrReuse("tool.b", "tok1", "u", toolrisk.RiskExternal, fp)
	list := c.List()
	if len(list) != 2 || list[0].ID != a.ID || list[1].ID != b.ID {
		t.Fatalf("list order: got %v, want [%s %s] oldest first", list, a.ID, b.ID)
	}
	if _, ok := c.Get("tc_nope"); ok {
		t.Fatal("Get unknown: want not ok")
	}
}
