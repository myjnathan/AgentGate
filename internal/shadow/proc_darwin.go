//go:build darwin

package shadow

import (
	"context"
	"os/exec"
	"strings"
	"time"
)

// ListProcesses returns the running process names on macOS via
// `ps -ax -o comm=` (command names only). Best-effort: a failed or
// timed-out ps yields an empty list, never an error, so a scan
// never fails the heartbeat.
func ListProcesses() ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "ps", "-ax", "-o", "comm=").Output()
	if err != nil {
		return nil, nil
	}
	var names []string
	for _, line := range strings.Split(string(out), "\n") {
		if name := strings.TrimSpace(line); name != "" {
			names = append(names, name)
		}
	}
	return names, nil
}
