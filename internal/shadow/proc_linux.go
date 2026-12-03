//go:build linux

package shadow

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ListProcesses returns the running process names on Linux, read
// from /proc/<pid>/comm (one line, the executable's basename). A
// best-effort snapshot: unreadable entries are skipped, and an
// unreadable /proc yields an empty list rather than an error, so a
// scan never fails the heartbeat.
func ListProcesses() ([]string, error) {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil, nil
	}
	var out []string
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		b, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if err != nil {
			continue
		}
		if name := strings.TrimSpace(string(b)); name != "" {
			out = append(out, name)
		}
	}
	return out, nil
}
