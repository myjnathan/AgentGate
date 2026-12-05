//go:build linux

package egress

import (
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// ScanOSConnections reads the local TCP table (backlog F45,
// slice 2) and summarizes the established outbound connections
// that belong to a known agent process: endpoint (raw IP — the
// table has no hostnames), owning process basename, one hit per
// socket. Loopback and unspecified remotes are skipped, listeners
// are skipped (only state 01, ESTABLISHED), the sidecar's own
// sockets are skipped (its dials are reported with exact
// hostnames under source "guard"), and processes outside the
// agent set are skipped — the F43 "only agents" boundary.
//
// procRoot is "/proc" in production and a fake tree in tests;
// selfPID excludes the caller's own sockets; agentProcesses is
// the lowercase basename set (from the shadow-AI signatures).
// Best-effort throughout: an unreadable table, fd directory or
// comm file only drops that entry, never the scan, so a scan
// failure can never fail the heartbeat that carries it.
func ScanOSConnections(procRoot string, selfPID int, agentProcesses map[string]bool) []ConnectionSummary {
	if len(agentProcesses) == 0 {
		return nil
	}
	// inode -> pid, from every process's socket fds.
	inodePID := map[string]int{}
	pids, err := os.ReadDir(procRoot)
	if err != nil {
		return nil
	}
	for _, e := range pids {
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid == selfPID || !e.IsDir() {
			continue
		}
		fds, err := os.ReadDir(filepath.Join(procRoot, e.Name(), "fd"))
		if err != nil {
			continue
		}
		for _, fd := range fds {
			target, err := os.Readlink(filepath.Join(procRoot, e.Name(), "fd", fd.Name()))
			if err != nil || !strings.HasPrefix(target, "socket:[") || !strings.HasSuffix(target, "]") {
				continue
			}
			inodePID[target[len("socket:["):len(target)-1]] = pid
		}
	}
	if len(inodePID) == 0 {
		return nil
	}
	var out []ConnectionSummary
	for _, table := range []string{"tcp", "tcp6"} {
		data, err := os.ReadFile(filepath.Join(procRoot, "net", table))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			f := strings.Fields(line)
			if len(f) < 10 || f[3] != "01" { // 01 = ESTABLISHED
				continue
			}
			remoteIP, remotePort := splitAddr(f[2])
			if remoteIP == nil || remotePort == 0 {
				continue
			}
			if remoteIP.IsLoopback() || remoteIP.IsUnspecified() {
				continue
			}
			pid, ok := inodePID[f[9]]
			if !ok {
				continue
			}
			comm, err := os.ReadFile(filepath.Join(procRoot, strconv.Itoa(pid), "comm"))
			if err != nil {
				continue
			}
			name := strings.ToLower(strings.TrimSpace(string(comm)))
			if name == "" || !agentProcesses[name] {
				continue
			}
			out = append(out, ConnectionSummary{
				Endpoint: remoteIP.String(), Process: name, Hits: 1, Source: SourceOS,
			})
		}
	}
	return NormalizeConnections(out)
}

// splitAddr parses a /proc/net/tcp{,6} address field ("hex:hexport")
// into an IP and a port. IPv4 is four bytes in little-endian
// order; IPv6 is four little-endian 32-bit words.
func splitAddr(field string) (net.IP, int) {
	parts := strings.Split(field, ":")
	if len(parts) != 2 {
		return nil, 0
	}
	port, err := strconv.ParseInt(parts[1], 16, 32)
	if err != nil {
		return nil, 0
	}
	raw := parts[0]
	if len(raw) == 8 {
		b := make([]byte, 4)
		for i := 0; i < 4; i++ {
			v, err := strconv.ParseUint(raw[i*2:i*2+2], 16, 8)
			if err != nil {
				return nil, 0
			}
			b[3-i] = byte(v)
		}
		return net.IP(b), int(port)
	}
	if len(raw) == 32 {
		b := make([]byte, 16)
		for w := 0; w < 4; w++ {
			for i := 0; i < 4; i++ {
				v, err := strconv.ParseUint(raw[w*8+i*2:w*8+i*2+2], 16, 8)
				if err != nil {
					return nil, 0
				}
				b[w*4+3-i] = byte(v)
			}
		}
		return net.IP(b), int(port)
	}
	return nil, 0
}
