package probe

import (
	"context"
	"net"
	"testing"
)

func startMockTCP(t *testing.T, handler func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				handler(conn)
			}(c)
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func TestProbePortsBannersAndReceipts(t *testing.T) {
	sshPort := startMockTCP(t, func(c net.Conn) {
		_, _ = c.Write([]byte("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"))
	})
	redisPort := startMockTCP(t, func(c net.Conn) {
		buf := make([]byte, 32)
		_, _ = c.Read(buf)
		_, _ = c.Write([]byte("+PONG\r\n"))
	})
	mysqlPort := startMockTCP(t, func(c net.Conn) {
		// Minimal MySQL v10 handshake packet: 4-byte header + 0x0a + "8.0.32\x00"
		pkt := append([]byte{0x10, 0x00, 0x00, 0x00, 0x0a}, []byte("8.0.32\x00")...)
		_, _ = c.Write(pkt)
	})

	pm := map[int]int{
		22:   sshPort,
		6379: redisPort,
		3306: mysqlPort,
	}
	s := session("127.0.0.0/8", pm, nil)
	s.g.Budget = 50
	res := s.probePorts(context.Background(), "example.com", lo)

	if len(res) != len(portAllowlist.Ports) {
		t.Fatalf("got %d port results, want %d", len(res), len(portAllowlist.Ports))
	}

	byPort := map[int]PortResult{}
	for _, r := range res {
		byPort[r.Port] = r
	}

	if got := byPort[22]; got.Status != "open" || got.Banner != "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1" {
		t.Fatalf("ssh port mismatch: %+v", got)
	}
	if got := byPort[6379]; got.Status != "open" || !got.Unauth || got.Banner != "Redis (no auth)" {
		t.Fatalf("redis unauth mismatch: %+v", got)
	}
	if got := byPort[3306]; got.Status != "open" || got.Banner != "MySQL/8.0.32" {
		t.Fatalf("mysql greeting mismatch: %+v", got)
	}

	// Verify tcp receipts were recorded.
	tcpReceipts := 0
	for _, r := range s.Receipts() {
		if r.Proto == "tcp" {
			tcpReceipts++
		}
	}
	if tcpReceipts != len(portAllowlist.Ports) {
		t.Fatalf("recorded %d tcp receipts, want %d", tcpReceipts, len(portAllowlist.Ports))
	}
}
