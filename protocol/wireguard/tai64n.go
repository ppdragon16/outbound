package wireguard

import (
	"bytes"
	"encoding/binary"
	"sync"
	"time"
)

const (
	tai64nSize    = 12
	tai64nBase    = uint64(0x400000000000000a)
	tai64nWhiten  = uint32(0x1000000 - 1)
	tai64nNanoInc = uint32(0x1000000)
)

// tai64nStamp is a 12-byte WireGuard TAI64N timestamp.
type tai64nStamp [tai64nSize]byte

func stampFromTime(t time.Time) tai64nStamp {
	var s tai64nStamp
	secs := tai64nBase + uint64(t.Unix())
	nano := uint32(t.Nanosecond()) &^ tai64nWhiten
	binary.BigEndian.PutUint64(s[:8], secs)
	binary.BigEndian.PutUint32(s[8:12], nano)
	return s
}

func (t1 tai64nStamp) After(t2 tai64nStamp) bool {
	return bytes.Compare(t1[:], t2[:]) > 0
}

type tai64nClock struct {
	mu   sync.Mutex
	last tai64nStamp
}

// next returns a strictly increasing TAI64N timestamp across rapid handshakes.
func (c *tai64nClock) next() tai64nStamp {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := stampFromTime(time.Now())
	if !now.After(c.last) {
		secs := binary.BigEndian.Uint64(c.last[:8])
		nano := binary.BigEndian.Uint32(c.last[8:12])
		if uint64(nano)+uint64(tai64nNanoInc) >= 1_000_000_000 {
			secs++
			nano = 0
		} else {
			nano += tai64nNanoInc
		}
		binary.BigEndian.PutUint64(now[:8], secs)
		binary.BigEndian.PutUint32(now[8:12], nano)
	}
	c.last = now
	return now
}
