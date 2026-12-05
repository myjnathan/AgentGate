//go:build !linux

package egress

// ScanOSConnections is a no-op off Linux (backlog F45, slice 2):
// the /proc TCP table does not exist there, and the guard-dialled
// summaries (source "guard") still work on every platform. macOS
// and Windows connection-table scans are a later slice, not a
// silent gap — see docs/egress-allowlist.md.
func ScanOSConnections(procRoot string, selfPID int, agentProcesses map[string]bool) []ConnectionSummary {
	return nil
}
