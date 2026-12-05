//go:build linux

package egress_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/myjnathan/agentgate/internal/egress"
)

// fakeProc builds a minimal /proc tree: two processes (an agent
// "codex" and a browser), a TCP table with an agent-owned
// off-list connection, a loopback connection, a listener, a
// browser-owned connection, an ownerless connection and a
// self-owned connection.
func fakeProc(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	mk := func(pid, comm string, sockets map[string]string) {
		dir := filepath.Join(root, pid, "fd")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, pid, "comm"), []byte(comm+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		for fd, inode := range sockets {
			if err := os.Symlink("socket:["+inode+"]", filepath.Join(dir, fd)); err != nil {
				t.Fatal(err)
			}
		}
	}
	// pid 100: the agent. fd 5 -> off-list 203.0.113.9:443,
	// fd 6 -> loopback, fd 7 -> a listener, fd 8 -> IPv6 2001:db8::1:443.
	mk("100", "codex", map[string]string{"5": "1001", "6": "1002", "7": "1003", "8": "2001"})
	// pid 200: a browser with an established connection.
	mk("200", "firefox", map[string]string{"3": "1004"})
	// pid 300: the caller itself (excluded via selfPID).
	mk("300", "ag-guard", map[string]string{"4": "1005"})
	netDir := filepath.Join(root, "net")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatal(err)
	}
	tcp := "  sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 0500000A:B26E 097100CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1001 1 0000000000000000 100 0 0 10 0\n" +
		"   1: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000  1000        0 1002 1 0000000000000000 100 0 0 10 0\n" +
		"   2: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1003 1 0000000000000000 100 0 0 10 0\n" +
		"   3: 0500000A:B26F 076433C6:0050 01 00000000:00000000 00:00000000 00000000  1000        0 1004 1 0000000000000000 100 0 0 10 0\n" +
		"   4: 0500000A:B270 097100CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 9999 1 0000000000000000 100 0 0 10 0\n" +
		"   5: 0500000A:B271 097100CB:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 1005 1 0000000000000000 100 0 0 10 0\n"
	if err := os.WriteFile(filepath.Join(netDir, "tcp"), []byte(tcp), 0o644); err != nil {
		t.Fatal(err)
	}
	tcp6 := "  sl  local_address rem_address   st tx_queue:rx_queue tr:tm->when retrnsmt   uid  timeout inode\n" +
		"   0: 00000000000000000000000000000000:0000 B80D0120000000000000000001000000:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 2001 1 0000000000000000 100 0 0 10 0\n"
	if err := os.WriteFile(filepath.Join(netDir, "tcp6"), []byte(tcp6), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func TestScanOSConnections(t *testing.T) {
	root := fakeProc(t)
	got := egress.ScanOSConnections(root, 300, map[string]bool{"codex": true})
	if len(got) != 2 {
		t.Fatalf("got %d connections, want 2: %+v", len(got), got)
	}
	// Sorted by endpoint: the IPv6 address sorts before the IPv4 one.
	if got[0].Endpoint != "2001:db8::1" || got[0].Process != "codex" || got[0].Source != "os" || got[0].Hits != 1 {
		t.Fatalf("first entry wrong: %+v", got[0])
	}
	if got[1].Endpoint != "203.0.113.9" || got[1].Process != "codex" || got[1].Source != "os" || got[1].Hits != 1 {
		t.Fatalf("second entry wrong: %+v", got[1])
	}
	// Loopback, the listener, the browser-owned connection, the
	// ownerless socket and the caller's own socket are all absent.
	for _, c := range got {
		if c.Endpoint == "127.0.0.1" || c.Process == "firefox" || c.Process == "ag-guard" {
			t.Fatalf("unexpected entry kept: %+v", c)
		}
	}
}

func TestScanOSConnectionsNoAgentSet(t *testing.T) {
	root := fakeProc(t)
	if got := egress.ScanOSConnections(root, 300, nil); got != nil {
		t.Fatalf("empty agent set returned %v", got)
	}
}

func TestScanOSConnectionsMissingProc(t *testing.T) {
	if got := egress.ScanOSConnections(filepath.Join(t.TempDir(), "nope"), 1, map[string]bool{"codex": true}); got != nil {
		t.Fatalf("missing proc root returned %v", got)
	}
}
