package wireguard

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"github.com/daeuniverse/outbound/pool"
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
		addrs []netip.Addr
		ttl   time.Duration
	)
	if wantV4 && st.LocalIPv4().IsValid() {
		a, t, err := r.queryType(ctx, st, host, 1) // A
		if err == nil {
			addrs = append(addrs, a...)
			if ttl == 0 || (t > 0 && t < ttl) {
				ttl = t
			}
		}
	}
	if wantV6 && st.LocalIPv6().IsValid() {
		a, t, err := r.queryType(ctx, st, host, 28) // AAAA
		if err == nil {
			addrs = append(addrs, a...)
			if ttl == 0 || (t > 0 && t < ttl) {
				ttl = t
			}
		}
	}
	if len(addrs) == 0 {
		return nil, errors.New("wireguard: in-tunnel DNS lookup returned no addresses for " + host)
	}
	if ttl > 0 {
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
	qctx, cancel := context.WithTimeout(ctx, dnsQueryTimeout)
	defer cancel()

	var idBuf [2]byte
	_, _ = rand.Read(idBuf[:])
	txID := binary.BigEndian.Uint16(idBuf[:])
	pkt, err := encodeDNSQuery(txID, host, qtype)
	if err != nil {
		return nil, 0, err
	}

	var lastErr error
	for _, srv := range r.servers {
		if qctx.Err() != nil {
			return nil, 0, qctx.Err()
		}
		pc, err := st.ListenUDP()
		if err != nil {
			return nil, 0, err
		}
		if dl, ok := qctx.Deadline(); ok {
			_ = pc.SetDeadline(dl)
		} else {
			_ = pc.SetDeadline(time.Now().Add(dnsQueryTimeout))
		}
		if _, err := pc.WriteToAddrPort(pkt, srv); err != nil {
			_ = pc.Close()
			lastErr = err
			continue
		}
		buf := pool.GetBuffer(1500)
		n, from, err := pc.ReadFromAddrPort(buf)
		_ = pc.Close()
		if err != nil {
			pool.PutBuffer(buf)
			lastErr = err
			continue
		}
		if from != srv {
			pool.PutBuffer(buf)
			lastErr = errors.New("wireguard: unexpected DNS responder address")
			continue
		}
		addrs, ttl, err := parseDNSResponse(buf[:n], txID, qtype)
		pool.PutBuffer(buf)
		if err != nil {
			lastErr = err
			continue
		}
		return addrs, ttl, nil
	}
	if lastErr == nil {
		lastErr = errors.New("wireguard: no DNS servers available")
	}
	return nil, 0, lastErr
}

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

func parseDNSResponse(msg []byte, txID, qtype uint16) ([]netip.Addr, time.Duration, error) {
	if len(msg) < 12 {
		return nil, 0, errors.New("wireguard: short DNS response")
	}
	if binary.BigEndian.Uint16(msg[0:2]) != txID {
		return nil, 0, errors.New("wireguard: DNS transaction ID mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return nil, 0, errors.New("wireguard: not a DNS response")
	}
	if flags&0x0200 != 0 {
		return nil, 0, errors.New("wireguard: truncated DNS response")
	}
	if rcode := flags & 0x000f; rcode != 0 {
		return nil, 0, errors.New("wireguard: DNS error response")
	}
	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))

	off := 12
	var err error
	for range qdCount {
		off, err = skipDNSName(msg, off)
		if err != nil || off+4 > len(msg) {
			return nil, 0, errors.New("wireguard: malformed DNS question")
		}
		off += 4
	}
	var addrs []netip.Addr
	var minTTL uint32
	for range anCount {
		off, err = skipDNSName(msg, off)
		if err != nil || off+10 > len(msg) {
			break
		}
		rt := binary.BigEndian.Uint16(msg[off : off+2])
		rc := binary.BigEndian.Uint16(msg[off+2 : off+4])
		ttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdLen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdLen > len(msg) {
			break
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
		if minTTL == 0 || ttl < minTTL {
			minTTL = ttl
		}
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

// resolveHostIPs resolves host via the system resolver as a fallback when no
// in-tunnel DNS server is configured.
func resolveHostIPs(ctx context.Context, host string, wantV4, wantV6 bool) ([]netip.Addr, error) {
	raw, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	var out []netip.Addr
	for _, a := range raw {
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
