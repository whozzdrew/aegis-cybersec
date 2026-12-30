package dnsx

import (
	"encoding/binary"
	"testing"
)

// answer builds a one-record response whose owner name is a compression pointer.
func answer(t Type, rcode byte, rdata []byte) []byte {
	q, _ := buildQuery(7, "example.com", t)
	m := append([]byte{}, q[:len(q)-11]...) // drop OPT
	m[2] |= 0x80
	m[3] = rcode
	m[11] = 0
	if rdata == nil {
		return m
	}
	m[7] = 1
	m = append(m, 0xc0, 12)
	m = binary.BigEndian.AppendUint16(m, uint16(t))
	m = append(m, 0, 1, 0, 0, 0, 60)
	m = binary.BigEndian.AppendUint16(m, uint16(len(rdata)))
	return append(m, rdata...)
}

func TestParse(t *testing.T) {
	cases := []struct {
		t     Type
		rdata []byte
		want  string
	}{
		{A, []byte{192, 0, 2, 1}, "192.0.2.1"},
		{MX, []byte{0, 10, 4, 'm', 'a', 'i', 'l', 0xc0, 12}, "10 mail.example.com"},
		{CNAME, []byte{3, 'W', 'W', 'W', 0xc0, 12}, "www.example.com"},
		{TXT, []byte{3, 'a', 'b', 'c', 2, 'd', 'e'}, "abcde"},
		{CAA, append([]byte{0, 5}, "issueca.test"...), `0 issue "ca.test"`},
		{CNAME, []byte{4, 'a', 0, '.', 'b', 0xc0, 12}, `a\000\046b.example.com`}, // hostile labels stay recognisable
		{TXT, []byte{3, 'a', 0, 'b'}, "ab"},
		{CAA, []byte{0, 3, 'i', 0, 's', 'x', 0}, `0 is "x"`},
	}
	for _, c := range cases {
		r, err := parse(answer(c.t, 0, c.rdata), 7, "example.com", c.t)
		if err != nil || len(r.Answers) != 1 || r.Answers[0].Data != c.want || r.Answers[0].Name != "example.com" {
			t.Errorf("%v: got %+v, %v; want %q", c.t, r, err, c.want)
		}
	}
	if r, err := parse(answer(A, 3, nil), 7, "example.com", A); err != nil || r.Status() != "NXDOMAIN" {
		t.Errorf("NXDOMAIN: %+v %v", r, err)
	}
	if _, err := parse(answer(A, 0, nil), 8, "example.com", A); err == nil {
		t.Error("accepted a response with the wrong ID")
	}
	if _, err := parse(answer(A, 0, nil), 7, "other.com", A); err == nil {
		t.Error("accepted a response to a different question")
	}
}

func FuzzParse(f *testing.F) {
	f.Add(answer(A, 0, []byte{1, 2, 3, 4}))
	f.Add(answer(MX, 0, []byte{0, 1, 0xc0, 12}))
	f.Add(answer(TXT, 0, []byte{9, 'x'}))
	f.Fuzz(func(t *testing.T, b []byte) {
		for _, ty := range []Type{A, MX, TXT, CAA, CNAME} {
			_, _ = parse(b, 7, "example.com", ty) // must not panic or hang
		}
	})
}
