package encryption

import (
	"errors"
	"net"
	"testing"
)

type failOnceConn struct {
	net.Conn
	failErr error
	writes  int
}

func (c *failOnceConn) Write(p []byte) (int, error) {
	c.writes++
	if c.failErr != nil {
		err := c.failErr
		c.failErr = nil
		return 0, err
	}
	return len(p), nil
}

func TestCommonConnAndXorConnLatchWriteBroken(t *testing.T) {
	boom := errors.New("tcp reset")
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	fc := &failOnceConn{Conn: c1, failErr: boom}
	key := make([]byte, 32)
	iv := make([]byte, 16)
	cc := NewCommonConn(fc, true)
	cc.UnitedKey = key
	cc.AEAD = NewAEAD(iv, key, true)

	if _, err := cc.Write([]byte("first")); !errors.Is(err, boom) {
		t.Fatalf("CommonConn first Write err = %v, want %v", err, boom)
	}
	if _, err := cc.Write([]byte("second")); !errors.Is(err, boom) {
		t.Fatalf("CommonConn second Write err = %v, want latched %v", err, boom)
	}
	if fc.writes != 1 {
		t.Fatalf("CommonConn underlying Write count = %d, want 1", fc.writes)
	}

	fc2 := &failOnceConn{Conn: c1, failErr: boom}
	xc := NewXorConn(fc2, NewCTR(key, iv), NewCTR(key, iv), 0, 0)
	if _, err := xc.Write([]byte("first")); !errors.Is(err, boom) {
		t.Fatalf("XorConn first Write err = %v, want %v", err, boom)
	}
	if _, err := xc.Write([]byte("second")); !errors.Is(err, boom) {
		t.Fatalf("XorConn second Write err = %v, want latched %v", err, boom)
	}
	if fc2.writes != 1 {
		t.Fatalf("XorConn underlying Write count = %d, want 1", fc2.writes)
	}
}
