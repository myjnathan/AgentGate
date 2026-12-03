//go:build !linux && !darwin && !windows

package shadow

// ListProcesses is not implemented on this OS: process evidence is
// unavailable, install evidence still works.
func ListProcesses() ([]string, error) { return nil, nil }
