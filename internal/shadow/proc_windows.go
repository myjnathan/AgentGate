//go:build windows

package shadow

import (
	"context"
	"encoding/csv"
	"os/exec"
	"strings"
	"time"
)

// ListProcesses returns the running process image names on Windows
// via `tasklist /FO CSV /NH`. Best-effort: a failed or timed-out
// tasklist yields an empty list, never an error, so a scan never
// fails the heartbeat.
func ListProcesses() ([]string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "tasklist", "/FO", "CSV", "/NH").Output()
	if err != nil {
		return nil, nil
	}
	r := csv.NewReader(strings.NewReader(string(out)))
	rows, err := r.ReadAll()
	if err != nil {
		return nil, nil
	}
	var names []string
	for _, row := range rows {
		if len(row) > 0 && strings.TrimSpace(row[0]) != "" {
			names = append(names, strings.TrimSpace(row[0]))
		}
	}
	return names, nil
}
