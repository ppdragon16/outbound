package wireguard

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/pool"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/wireguard/netstack"
)

const (
	dnsQueryTimeout = 2 * time.Second
	dnsCacheMax     = 64
)

type dnsCacheEntry struct {
	addrs  []netip.Addr
	expiry time.Time
}

type tunnelDNS struct {
	servers []netip.AddrPort
	mu      sync.Mutex
	cache   map[string]dnsCacheEntry
}

func newTunnelDNS(servers []netip.AddrPort) *tunnelDNS {
	if len(servers) == 0 {
		return nil
	}
	return &tunnelDNS{
		servers: servers,
		cache:   make(map[string]dnsCacheEntry),
	}
}

func (r *tunnelDNS) resolve(ctx context.Context, st *netstack.Stack, host string, wantV4, wantV6 bool) ([]netip.Addr, error) {
	key := strings.ToLower(strings.TrimSuffix(host, "."))
	if wantV4 && !wantV6 {
		key += "#4"
	} else if wantV6 && !wantV4 {
		key += "#6"
	}
	r.mu.Lock()
	if ent, ok := r.cache[key]; ok && time.Now().Before(ent.expiry) {
		out := append([]netip.Addr(nil), ent.addrs...)
		r.mu.Unlock()
		return out, nil
	}
	r.mu.Unlock()

	var (
		addrs      []netip.Addr
		ttl        time.Duration
		hasTTL     bool
		sawZeroTTL bool
		doV4       = wantV4 && st.LocalIPv4().IsValid()
		doV6       = wantV6 && st.LocalIPv6().IsValid()
	)
	merge := func(a []netip.Addr, t time.Duration) {
		addrs = append(addrs, a...)
		if len(a) == 0 {
			return
		}
		if t == 0 {
			sawZeroTTL = true
			return
		}
		if !hasTTL || t < ttl {
			ttl = t
			hasTTL = true
		}
	}
	if doV4 && doV6 {
		type res struct {
			addrs []netip.Addr
			ttl   time.Duration
			err   error
		}
		ch4 := make(chan res, 1)
		ch6 := make(chan res, 1)
		go func() {
			a, t, err := r.queryType(ctx, st, host, 1)
			ch4 <- res{a, t, err}
		}()
		go func() {
			a, t, err := r.queryType(ctx, st, host, 28)
			ch6 <- res{a, t, err}
		}()
		r4, r6 := <-ch4, <-ch6
		if r4.err == nil {
			merge(r4.addrs, r4.ttl)
		}
		if r6.err == nil {
			merge(r6.addrs, r6.ttl)
		}
	} else if doV4 {
		a, t, err := r.queryType(ctx, st, host, 1) // A
		if err == nil {
			merge(a, t)
		}
	} else if doV6 {
		a, t, err := r.queryType(ctx, st, host, 28) // AAAA
		if err == nil {
			merge(a, t)
		}
	}
	if len(addrs) == 0 {
		return nil, errors.New("wireguard: in-tunnel DNS lookup returned no addresses for " + host)
	}
	if hasTTL && !sawZeroTTL && ttl > 0 {
		if ttl > 5*time.Minute {
			ttl = 5 * time.Minute
		}
		r.mu.Lock()
		if len(r.cache) >= dnsCacheMax {
			for k := range r.cache {
				delete(r.cache, k)
				break
			}
		}
		r.cache[key] = dnsCacheEntry{
			addrs:  append([]netip.Addr(nil), addrs...),
			expiry: time.Now().Add(ttl),
		}
		r.mu.Unlock()
	}
	return addrs, nil
}

func (r *tunnelDNS) queryType(ctx context.Context, st *netstack.Stack, host string, qtype uint16) ([]netip.Addr, time.Duration, error) {
	var idBuf [2]byte
	_, _ = rand.Read(idBuf[:])
	txID := binary.BigEndian.Uint16(idBuf[:])
	pkt, err := encodeDNSQuery(txID, host, qtype)
	if err != nil {
		return nil, 0, err
	}

	var lastErr error
	for _, srv := range r.servers {
		if ctx.Err() != nil {
			return nil, 0, ctx.Err()
		}
		srvCtx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
		pc, err := st.ListenUDP()
		if err != nil {
			cancel()
			return nil, 0, err
		}
		stopCancel := context.AfterFunc(srvCtx, func() {
			_ = pc.Close()
		})
		if dl, ok := srvCtx.Deadline(); ok {
			_ = pc.SetDeadline(dl)
		}
		if _, err := pc.WriteToAddrPort(pkt, srv); err != nil {
			stopCancel()
			_ = pc.Close()
			cancel()
			lastErr = err
			continue
		}
		buf := pool.GetBuffer(1500)
		var (
			addrs []netip.Addr
			ttl   time.Duration
			got   bool
		)
		for {
			n, from, rerr := pc.ReadFromAddrPort(buf)
			if rerr != nil {
				lastErr = rerr
				break
			}
			if from != srv {
				continue
			}
			a, t, perr := parseDNSResponse(buf[:n], txID, host, qtype)
			if perr != nil {
				if errors.Is(perr, errDNSMismatch) {
					continue
				}
				lastErr = perr
				break
			}
			addrs, ttl, got = a, t, true
			break
		}
		pool.PutBuffer(buf)
		stopCancel()
		_ = pc.Close()
		cancel()
		if got {
			return addrs, ttl, nil
		}
	}
	if lastErr == nil {
		lastErr = errors.New("wireguard: no DNS servers available")
	}
	return nil, 0, lastErr
}

var errDNSMismatch = errors.New("wireguard: DNS response mismatch")

func encodeDNSQuery(txID uint16, host string, qtype uint16) ([]byte, error) {
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 {
		return nil, errors.New("wireguard: invalid DNS query hostname")
	}
	buf := make([]byte, 0, 12+len(host)+6)
	var hdr [12]byte
	binary.BigEndian.PutUint16(hdr[0:2], txID)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	buf = append(buf, hdr[:]...)
	for label := range strings.SplitSeq(host, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, errors.New("wireguard: invalid DNS label")
		}
		buf = append(buf, byte(len(label)))
		buf = append(buf, label...)
	}
	buf = append(buf, 0)
	var qtail [4]byte
	binary.BigEndian.PutUint16(qtail[0:2], qtype)
	binary.BigEndian.PutUint16(qtail[2:4], 1) // IN
	buf = append(buf, qtail[:]...)
	return buf, nil
}

func readDNSNameString(msg []byte, off int) (string, int, error) {
	var b strings.Builder
	cur := off
	nextOff := -1
	jumped := false
	for range 128 {
		if cur >= len(msg) {
			return "", 0, errors.New("wireguard: truncated DNS name")
		}
		l := msg[cur]
		if l == 0 {
			if !jumped {
				nextOff = cur + 1
			}
			return b.String(), nextOff, nil
		}
		if l&0xc0 == 0xc0 {
			if cur+1 >= len(msg) {
				return "", 0, errors.New("wireguard: truncated DNS pointer")
			}
			if !jumped {
				nextOff = cur + 2
				jumped = true
			}
			cur = int(l&0x3f)<<8 | int(msg[cur+1])
			continue
		}
		if l&0xc0 != 0 {
			return "", 0, errors.New("wireguard: invalid DNS label type")
		}
		end := cur + 1 + int(l)
		if end > len(msg) {
			return "", 0, errors.New("wireguard: truncated DNS label")
		}
		if b.Len() > 0 {
			b.WriteByte('.')
		}
		b.Write(msg[cur+1 : end])
		cur = end
	}
	return "", 0, errors.New("wireguard: DNS name too long")
}

func parseDNSResponse(msg []byte, txID uint16, expectedHost string, qtype uint16) ([]netip.Addr, time.Duration, error) {
	if len(msg) < 12 {
		return nil, 0, errors.New("wireguard: short DNS response")
	}
	if binary.BigEndian.Uint16(msg[0:2]) != txID {
		return nil, 0, errDNSMismatch
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return nil, 0, errDNSMismatch
	}
	if flags&0x0200 != 0 {
		return nil, 0, errors.New("wireguard: truncated DNS response")
	}
	if rcode := flags & 0x000f; rcode != 0 {
		return nil, 0, errors.New("wireguard: DNS error response")
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	if qdCount != 1 {
		return nil, 0, errDNSMismatch
	}

	off := 12
	qname, nextOff, err := readDNSNameString(msg, off)
	if err != nil || nextOff+4 > len(msg) {
		return nil, 0, errors.New("wireguard: malformed DNS question")
	}
	qt := binary.BigEndian.Uint16(msg[nextOff : nextOff+2])
	qc := binary.BigEndian.Uint16(msg[nextOff+2 : nextOff+4])
	if qt != qtype || qc != 1 || !strings.EqualFold(strings.TrimSuffix(qname, "."), strings.TrimSuffix(expectedHost, ".")) {
		return nil, 0, errDNSMismatch
	}
	off = nextOff + 4

	var (
		addrs      []netip.Addr
		minTTL     uint32
		hasTTL     bool
		sawZeroTTL bool
	)
	for range anCount {
		off, err = skipDNSName(msg, off)
		if err != nil || off+10 > len(msg) {
			return nil, 0, errors.New("wireguard: truncated DNS answer record")
		}
		rt := binary.BigEndian.Uint16(msg[off : off+2])
		rc := binary.BigEndian.Uint16(msg[off+2 : off+4])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdLen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdLen > len(msg) {
			return nil, 0, errors.New("wireguard: truncated DNS answer rdata")
		}
		rdata := msg[off : off+rdLen]
		off += rdLen
		if rc != 1 || rt != qtype {
			continue
		}
		if qtype == 1 && rdLen == 4 {
			addrs = append(addrs, netip.AddrFrom4([4]byte(rdata)))
		} else if qtype == 28 && rdLen == 16 {
			addrs = append(addrs, netip.AddrFrom16([16]byte(rdata)))
		} else {
			continue
		}
		if ttl == 0 {
			sawZeroTTL = true
		} else if !hasTTL || ttl < minTTL {
			minTTL = ttl
			hasTTL = true
		}
	}
	if sawZeroTTL || !hasTTL {
		return addrs, 0, nil
	}
	return addrs, time.Duration(minTTL) * time.Second, nil
}

func skipDNSName(msg []byte, off int) (int, error) {
	for range 128 {
		if off >= len(msg) {
			return 0, errors.New("wireguard: truncated DNS name")
		}
		b := msg[off]
		if b == 0 {
			return off + 1, nil
		}
		if b&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return 0, errors.New("wireguard: truncated DNS pointer")
			}
			return off + 2, nil
		}
		if b&0xc0 != 0 {
			return 0, errors.New("wireguard: invalid DNS label type")
		}
		off += 1 + int(b)
	}
	return 0, errors.New("wireguard: DNS name too long")
}

// resolveHostIPs resolves host via the parent dialer's DNS policy as a fallback
// when no in-tunnel DNS server is configured.
func resolveHostIPs(ctx context.Context, parentDialer netproxy.Dialer, host string, wantV4, wantV6 bool) ([]netip.Addr, error) {
	raw, err := direct.ResolveHostWithDialer(ctx, parentDialer, host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, s := range raw {
		a, perr := netip.ParseAddr(s)
		if perr != nil {
			continue
		}
		a = a.Unmap()
		if (a.Is4() && wantV4) || (a.Is6() && wantV6) {
			out = append(out, a)
		}
	}
	if len(out) == 0 {
		return nil, errors.New("wireguard: no matching address family found for " + host)
	}
	return out, nil
}
