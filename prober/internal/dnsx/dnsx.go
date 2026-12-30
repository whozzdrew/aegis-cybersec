// Package dnsx is a small DNS client. net.Resolver hides response codes and has
// no CAA support, and telling NXDOMAIN from SERVFAIL is essential here: one
// means a name is gone, the other means we do not know.
package dnsx

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"time"
)

type Type uint16

const (
	A     Type = 1
	NS    Type = 2
	CNAME Type = 5
	MX    Type = 15
	TXT   Type = 16
	AAAA  Type = 28
	CAA   Type = 257
)

func (t Type) String() string {
	switch t {
	case A:
		return "A"
	case NS:
		return "NS"
	case CNAME:
		return "CNAME"
	case MX:
		return "MX"
	case TXT:
		return "TXT"
	case AAAA:
		return "AAAA"
	case CAA:
		return "CAA"
	}
	return fmt.Sprintf("TYPE%d", uint16(t))
}

type Record struct {
	Name string
	Type Type
	TTL  uint32
	Data string
}

type Response struct {
	RCode   int
	Answers []Record
}

func (r *Response) Status() string {
	switch r.RCode {
	case 0:
		return "NOERROR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 5:
		return "REFUSED"
	}
	return fmt.Sprintf("RCODE%d", r.RCode)
}

var errFormat = errors.New("malformed DNS message")

// Client queries one recursive resolver.
type Client struct {
	Server  string // host:port
	Timeout time.Duration
}

func (c *Client) Query(ctx context.Context, name string, t Type) (*Response, error) {
	var id [2]byte
	if _, err := rand.Read(id[:]); err != nil {
		return nil, err
	}
	msg, err := buildQuery(binary.BigEndian.Uint16(id[:]), name, t)
	if err != nil {
		return nil, err
	}
	var last error
	for range 2 {
		raw, err := c.exchange(ctx, "udp", msg)
		if err == nil && len(raw) > 2 && raw[2]&0x02 != 0 { // truncated: retry over TCP
			raw, err = c.exchange(ctx, "tcp", msg)
		}
		if err == nil {
			var resp *Response
			if resp, err = parse(raw, binary.BigEndian.Uint16(id[:]), name, t); err == nil {
				return resp, nil
			}
		}
		last = err
		if ctx.Err() != nil {
			break
		}
	}
	return nil, last
}

func (c *Client) exchange(ctx context.Context, network string, msg []byte) ([]byte, error) {
	d := net.Dialer{Timeout: c.Timeout}
	conn, err := d.DialContext(ctx, network, c.Server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	deadline := time.Now().Add(c.Timeout)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)
	if network == "tcp" {
		framed := binary.BigEndian.AppendUint16(make([]byte, 0, len(msg)+2), uint16(len(msg)))
		if _, err := conn.Write(append(framed, msg...)); err != nil {
			return nil, err
		}
		var n [2]byte
		if _, err := io.ReadFull(conn, n[:]); err != nil {
			return nil, err
		}
		buf := make([]byte, binary.BigEndian.Uint16(n[:]))
		_, err := io.ReadFull(conn, buf)
		return buf, err
	}
	if _, err := conn.Write(msg); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		if n >= 2 && buf[0] == msg[0] && buf[1] == msg[1] { // ignore datagrams with another ID
			return buf[:n], nil
		}
	}
}

func buildQuery(id uint16, name string, t Type) ([]byte, error) {
	b := make([]byte, 12, 64+len(name))
	binary.BigEndian.PutUint16(b[0:], id)
	b[2] = 0x01 // recursion desired
	binary.BigEndian.PutUint16(b[4:], 1)
	binary.BigEndian.PutUint16(b[10:], 1)
	for _, l := range strings.Split(name, ".") {
		if len(l) == 0 || len(l) > 63 {
			return nil, errFormat
		}
		b = append(append(b, byte(len(l))), l...)
	}
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(t))
	b = binary.BigEndian.AppendUint16(b, 1)
	// EDNS0 OPT, 1232-byte payload
	return append(b, 0, 0, 41, 0x04, 0xd0, 0, 0, 0, 0, 0, 0), nil
}

func readName(m []byte, off int) (string, int, error) {
	var sb strings.Builder
	end := -1
	for hops := 0; ; {
		if off >= len(m) {
			return "", 0, errFormat
		}
		n := int(m[off])
		switch {
		case n == 0:
			if end < 0 {
				end = off + 1
			}
			return strings.ToLower(sb.String()), end, nil
		case n&0xc0 == 0xc0:
			if off+1 >= len(m) {
				return "", 0, errFormat
			}
			if hops++; hops > 32 {
				return "", 0, errFormat
			}
			if end < 0 {
				end = off + 2
			}
			off = (n&0x3f)<<8 | int(m[off+1])
		case n&0xc0 != 0 || off+1+n > len(m) || sb.Len()+n > 255:
			return "", 0, errFormat
		default:
			if sb.Len() > 0 {
				sb.WriteByte('.')
			}
			sb.Write(m[off+1 : off+1+n])
			off += 1 + n
		}
	}
}

func parse(m []byte, id uint16, name string, t Type) (*Response, error) {
	if len(m) < 12 || binary.BigEndian.Uint16(m) != id || m[2]&0x80 == 0 || binary.BigEndian.Uint16(m[4:]) != 1 {
		return nil, errFormat
	}
	r := &Response{RCode: int(m[3] & 0x0f)}
	qn, off, err := readName(m, 12)
	if err != nil || off+4 > len(m) || qn != name || Type(binary.BigEndian.Uint16(m[off:])) != t {
		return nil, errFormat
	}
	off += 4
	for range binary.BigEndian.Uint16(m[6:]) {
		var rn string
		if rn, off, err = readName(m, off); err != nil || off+10 > len(m) {
			return nil, errFormat
		}
		rt := Type(binary.BigEndian.Uint16(m[off:]))
		ttl := binary.BigEndian.Uint32(m[off+4:])
		n := int(binary.BigEndian.Uint16(m[off+8:]))
		off += 10
		if off+n > len(m) {
			return nil, errFormat
		}
		data, known, err := rdata(m, off, n, rt)
		if err != nil {
			return nil, err
		}
		if known {
			r.Answers = append(r.Answers, Record{rn, rt, ttl, data})
		}
		off += n
	}
	return r, nil
}

func rdata(m []byte, off, n int, t Type) (string, bool, error) {
	d := m[off : off+n]
	switch t {
	case A, AAAA:
		a, ok := netip.AddrFromSlice(d)
		if !ok || a.Is4() != (t == A) {
			return "", false, errFormat
		}
		return a.String(), true, nil
	case NS, CNAME:
		s, _, err := readName(m, off)
		return s, true, err
	case MX:
		if n < 3 {
			return "", false, errFormat
		}
		s, _, err := readName(m, off+2)
		return fmt.Sprintf("%d %s", binary.BigEndian.Uint16(d), s), true, err
	case TXT:
		var sb strings.Builder
		for i := 0; i < n; {
			l := int(d[i])
			if i+1+l > n {
				return "", false, errFormat
			}
			sb.Write(d[i+1 : i+1+l])
			i += 1 + l
		}
		return strings.ToValidUTF8(strings.ReplaceAll(sb.String(), "\x00", ""), "\uFFFD"), true, nil
	case CAA:
		if n < 2 || 2+int(d[1]) > n {
			return "", false, errFormat
		}
		v := strings.ToValidUTF8(string(d[2+int(d[1]):]), "\uFFFD")
		return fmt.Sprintf("%d %s %q", d[0], strings.ToValidUTF8(string(d[2:2+int(d[1])]), ""), v), true, nil
	}
	return "", false, nil
}
