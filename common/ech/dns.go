package ech

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/daeuniverse/outbound/pkg/fastrand"
	"github.com/daeuniverse/outbound/pool"
)

const (
	dnsTypeSVCB  uint16 = 64
	dnsTypeHTTPS uint16 = 65
	dnsTypeOPT   uint16 = 41
	dnsClassIN   uint16 = 1

	svcbParamECH uint16 = 5

	ednsUDPSize   = 1232
	maxDNSRespLen = 64 << 10
)

// DialFunc dials a network connection for DNS/DoH queries (injected by
// protocol/direct so queries carry SO_MARK and bypass TPROXY).
type DialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

// ResolverFunc resolves the raw ECHConfigList and TTL for domain.
type ResolverFunc func(ctx context.Context, domain string) (configList []byte, ttl time.Duration, err error)

type resolverHolder struct {
	fn ResolverFunc
}

type dialerHolder struct {
	fn     DialFunc
	client *http.Client
}

var (
	customResolver atomic.Pointer[resolverHolder]
	defaultDialer  atomic.Pointer[dialerHolder]
	defaultDNS     atomic.Pointer[string]

	resolvConfMu      sync.Mutex
	resolvConfModTime time.Time
	resolvConfSize    int64
	resolvConfAddrs   []string
)

func init() {
	var d net.Dialer
	SetDefaultDialer(d.DialContext)
}

// SetResolver installs a process-wide ECH HTTPS RR resolver used when no
// per-link/global ech_dns override is set. Passing nil restores the built-in
// DNS/DoH resolver.
func SetResolver(fn ResolverFunc) {
	if fn == nil {
		customResolver.Store(nil)
		return
	}
	customResolver.Store(&resolverHolder{fn: fn})
}

// SetDefaultDialer installs the dialer used by the built-in DNS/DoH resolver
// (e.g. direct.Direct.DialContext carrying SO_MARK in dae).
func SetDefaultDialer(fn DialFunc) {
	if fn == nil {
		var d net.Dialer
		fn = d.DialContext
	}
	tr := &http.Transport{
		DialContext:         fn,
		ForceAttemptHTTP2:   true,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 8 * time.Second,
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
	}
	old := defaultDialer.Swap(&dialerHolder{
		fn:     fn,
		client: &http.Client{Transport: tr},
	})
	if old != nil && old.client != nil {
		old.client.CloseIdleConnections()
	}
}

// SetDefaultDNS configures the fallback DNS server (e.g. dae's fallback_resolver)
// raced alongside /etc/resolv.conf when no explicit ech_dns is specified.
func SetDefaultDNS(addr string) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		defaultDNS.Store(nil)
		return
	}
	defaultDNS.Store(&addr)
}

func resolveHTTPSRecord(ctx context.Context, domain, dnsServer string) ([]byte, time.Duration, error) {
	if dnsServer != "" {
		return queryHTTPSFromServer(ctx, domain, dnsServer)
	}
	if h := customResolver.Load(); h != nil && h.fn != nil {
		return h.fn(ctx, domain)
	}

	// Build candidate list: /etc/resolv.conf nameservers + configured fallback DNS.
	var servers []string
	seen := make(map[string]struct{}, 4)
	addServer := func(s string) {
		s = normalizeDNSAddr(s)
		if s == "" {
			return
		}
		if _, dup := seen[s]; !dup {
			seen[s] = struct{}{}
			servers = append(servers, s)
		}
	}
	for _, s := range systemNameservers() {
		addServer(s)
	}
	if p := defaultDNS.Load(); p != nil && *p != "" {
		addServer(*p)
	}
	if len(servers) == 0 {
		addServer("8.8.8.8:53")
	}
	if len(servers) == 1 {
		return queryHTTPSFromServer(ctx, domain, servers[0])
	}
	return raceHTTPSQueries(ctx, domain, servers)
}

func raceHTTPSQueries(ctx context.Context, domain string, servers []string) ([]byte, time.Duration, error) {
	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	type res struct {
		cfg []byte
		ttl time.Duration
		err error
	}
	ch := make(chan res, len(servers))
	for _, srv := range servers {
		go func(s string) {
			cfg, ttl, err := queryHTTPSFromServer(raceCtx, domain, s)
			ch <- res{cfg: cfg, ttl: ttl, err: err}
		}(srv)
	}
	var errs []error
	for range servers {
		select {
		case r := <-ch:
			if r.err == nil {
				return r.cfg, r.ttl, nil
			}
			errs = append(errs, r.err)
		case <-ctx.Done():
			return nil, 0, ctx.Err()
		}
	}
	return nil, 0, errors.Join(errs...)
}

func queryHTTPSFromServer(ctx context.Context, domain, server string) ([]byte, time.Duration, error) {
	server = strings.TrimSpace(server)
	lower := strings.ToLower(server)
	if strings.HasPrefix(lower, "https://") {
		return queryHTTPSDoH(ctx, domain, server)
	}
	forceTCP := false
	addr := server
	if strings.HasPrefix(lower, "tcp://") {
		forceTCP = true
		addr = server[6:]
	} else if strings.HasPrefix(lower, "udp://") {
		addr = server[6:]
	}
	addr = normalizeDNSAddr(addr)
	if addr == "" {
		return nil, 0, fmt.Errorf("ech: invalid DNS server %q", server)
	}
	if forceTCP {
		return queryHTTPSTCP(ctx, domain, addr)
	}
	cfg, ttl, truncated, err := queryHTTPSUDP(ctx, domain, addr)
	if truncated {
		if tcpCfg, tcpTTL, tcpErr := queryHTTPSTCP(ctx, domain, addr); tcpErr == nil {
			return tcpCfg, tcpTTL, nil
		}
		if err == nil {
			return cfg, ttl, nil
		}
	}
	if err == nil {
		return cfg, ttl, nil
	}
	return nil, 0, err
}

func normalizeDNSAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	lower := strings.ToLower(raw)
	if strings.HasPrefix(lower, "https://") {
		return raw
	}
	if _, _, err := net.SplitHostPort(raw); err == nil {
		return raw
	}
	if ip, err := netip.ParseAddr(raw); err == nil {
		return net.JoinHostPort(ip.String(), "53")
	}
	return raw
}

func systemNameservers() []string {
	const path = "/etc/resolv.conf"
	fi, err := os.Stat(path)
	if err != nil {
		return nil
	}
	resolvConfMu.Lock()
	defer resolvConfMu.Unlock()
	if !resolvConfModTime.IsZero() && fi.ModTime().Equal(resolvConfModTime) && fi.Size() == resolvConfSize {
		return resolvConfAddrs
	}
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var addrs []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if idx := strings.IndexAny(line, "#;"); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if ip, err := netip.ParseAddr(fields[1]); err == nil {
				addrs = append(addrs, net.JoinHostPort(ip.String(), "53"))
				if len(addrs) >= 2 {
					break
				}
			}
		}
	}
	resolvConfModTime = fi.ModTime()
	resolvConfSize = fi.Size()
	resolvConfAddrs = addrs
	return addrs
}

// buildHTTPSQuery encodes a DNS query for domain TYPE=HTTPS (65) CLASS=IN with
// an EDNS0 OPT record into dst (returning the filled slice).
func buildHTTPSQuery(dst []byte, id uint16, domain string) ([]byte, error) {
	domain = strings.TrimSuffix(strings.TrimSpace(domain), ".")
	if domain == "" || len(domain) > 253 {
		return nil, fmt.Errorf("ech: invalid DNS query name %q", domain)
	}
	// Header (12 bytes): ID, Flags=RD(0x0100), QDCOUNT=1, AN=0, NS=0, ARCOUNT=1 (EDNS0 OPT)
	dst = append(dst[:0],
		byte(id>>8), byte(id),
		0x01, 0x00, // standard query, RD=1
		0x00, 0x01, // QDCOUNT=1
		0x00, 0x00, // ANCOUNT=0
		0x00, 0x00, // NSCOUNT=0
		0x00, 0x01, // ARCOUNT=1 (OPT)
	)
	for start := 0; start < len(domain); {
		dot := strings.IndexByte(domain[start:], '.')
		var label string
		if dot < 0 {
			label = domain[start:]
			start = len(domain)
		} else {
			label = domain[start : start+dot]
			start += dot + 1
		}
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("ech: invalid DNS label in %q", domain)
		}
		dst = append(dst, byte(len(label)))
		dst = append(dst, label...)
	}
	dst = append(dst, 0x00) // root label
	dst = binary.BigEndian.AppendUint16(dst, dnsTypeHTTPS)
	dst = binary.BigEndian.AppendUint16(dst, dnsClassIN)
	// EDNS0 OPT RR: NAME=0x00, TYPE=41, CLASS=ednsUDPSize, TTL=0, RDLENGTH=0
	dst = append(dst, 0x00)
	dst = binary.BigEndian.AppendUint16(dst, dnsTypeOPT)
	dst = binary.BigEndian.AppendUint16(dst, ednsUDPSize)
	dst = append(dst, 0, 0, 0, 0, 0, 0)
	return dst, nil
}

func queryHTTPSDoH(ctx context.Context, domain, dohURL string) ([]byte, time.Duration, error) {
	var qbuf [320]byte
	// RFC 8484 §4.1: DoH requests SHOULD use DNS message ID 0.
	wire, err := buildHTTPSQuery(qbuf[:0], 0, domain)
	if err != nil {
		return nil, 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, dohURL, bytes.NewReader(wire))
	if err != nil {
		return nil, 0, fmt.Errorf("ech: build DoH request: %w", err)
	}
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")

	resp, err := defaultDialer.Load().client.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("ech: DoH query %s for %s: %w", dohURL, domain, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return nil, 0, fmt.Errorf("ech: DoH %s returned HTTP %d for %s", dohURL, resp.StatusCode, domain)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDNSRespLen))
	if err != nil {
		return nil, 0, fmt.Errorf("ech: read DoH body: %w", err)
	}
	cfg, ttl, _, err := parseHTTPSResponse(body, 0, false)
	if err != nil {
		return nil, 0, fmt.Errorf("ech: parse DoH HTTPS response for %s: %w", domain, err)
	}
	return cfg, ttl, nil
}

func queryHTTPSUDP(ctx context.Context, domain, addr string) ([]byte, time.Duration, bool, error) {
	var idBuf [2]byte
	fastrand.Read(idBuf[:])
	id := binary.BigEndian.Uint16(idBuf[:])

	buf := pool.GetBuffer(4096)
	defer pool.PutBuffer(buf)
	wire, err := buildHTTPSQuery(buf[:0], id, domain)
	if err != nil {
		return nil, 0, false, err
	}
	conn, err := defaultDialer.Load().fn(ctx, "udp", addr)
	if err != nil {
		return nil, 0, false, fmt.Errorf("ech: dial DNS UDP %s: %w", addr, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(dnsQueryTimeout))
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
		defer stop()
	}
	if err := ctx.Err(); err != nil {
		return nil, 0, false, fmt.Errorf("ech: DNS UDP %s: %w", addr, err)
	}
	if _, err := conn.Write(wire); err != nil {
		return nil, 0, false, fmt.Errorf("ech: write DNS UDP %s: %w", addr, err)
	}
	n, err := conn.Read(buf)
	if err != nil {
		return nil, 0, false, fmt.Errorf("ech: read DNS UDP %s: %w", addr, err)
	}
	cfg, ttl, tc, err := parseHTTPSResponse(buf[:n], id, true)
	if err != nil {
		return nil, 0, tc, fmt.Errorf("ech: DNS UDP %s for %s: %w", addr, domain, err)
	}
	return cfg, ttl, tc, nil
}

func queryHTTPSTCP(ctx context.Context, domain, addr string) ([]byte, time.Duration, error) {
	var idBuf [2]byte
	fastrand.Read(idBuf[:])
	id := binary.BigEndian.Uint16(idBuf[:])

	qbuf := pool.GetBuffer(322)
	wire, err := buildHTTPSQuery(qbuf[2:2], id, domain)
	if err != nil {
		pool.PutBuffer(qbuf)
		return nil, 0, err
	}
	binary.BigEndian.PutUint16(qbuf[:2], uint16(len(wire)))
	qLen := 2 + len(wire)

	conn, err := defaultDialer.Load().fn(ctx, "tcp", addr)
	if err != nil {
		pool.PutBuffer(qbuf)
		return nil, 0, fmt.Errorf("ech: dial DNS TCP %s: %w", addr, err)
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	} else {
		_ = conn.SetDeadline(time.Now().Add(dnsQueryTimeout))
	}
	if ctx.Done() != nil {
		stop := context.AfterFunc(ctx, func() { _ = conn.SetDeadline(time.Now()) })
		defer stop()
	}
	if err := ctx.Err(); err != nil {
		pool.PutBuffer(qbuf)
		return nil, 0, fmt.Errorf("ech: DNS TCP %s: %w", addr, err)
	}
	_, err = conn.Write(qbuf[:qLen])
	if err != nil {
		pool.PutBuffer(qbuf)
		return nil, 0, fmt.Errorf("ech: write DNS TCP %s: %w", addr, err)
	}
	if _, err := io.ReadFull(conn, qbuf[:2]); err != nil {
		pool.PutBuffer(qbuf)
		return nil, 0, fmt.Errorf("ech: read DNS TCP length %s: %w", addr, err)
	}
	respLen := int(binary.BigEndian.Uint16(qbuf[:2]))
	pool.PutBuffer(qbuf)
	if respLen < 12 || respLen > maxDNSRespLen {
		return nil, 0, fmt.Errorf("ech: invalid DNS TCP response length %d", respLen)
	}
	rbuf := pool.GetBuffer(respLen)
	defer pool.PutBuffer(rbuf)
	if _, err := io.ReadFull(conn, rbuf[:respLen]); err != nil {
		return nil, 0, fmt.Errorf("ech: read DNS TCP body %s: %w", addr, err)
	}
	cfg, ttl, _, err := parseHTTPSResponse(rbuf[:respLen], id, true)
	if err != nil {
		return nil, 0, fmt.Errorf("ech: DNS TCP %s for %s: %w", addr, domain, err)
	}
	return cfg, ttl, nil
}

// skipDNSName skips a wire-format DNS name (including compression pointers)
// starting at off, returning the offset immediately after the name.
func skipDNSName(msg []byte, off int) (int, bool) {
	for off < len(msg) {
		l := int(msg[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 == 0xC0 {
			if off+2 > len(msg) {
				return 0, false
			}
			return off + 2, true
		}
		if l&0xC0 != 0 {
			return 0, false
		}
		off += 1 + l
	}
	return 0, false
}

// parseHTTPSResponse extracts the ECHConfigList (SvcParam key 5) from the
// lowest-priority ServiceMode HTTPS/SVCB answer RR.
func parseHTTPSResponse(msg []byte, expectID uint16, checkID bool) (cfg []byte, ttl time.Duration, truncated bool, err error) {
	if len(msg) < 12 {
		return nil, 0, false, errors.New("short DNS response")
	}
	if checkID && binary.BigEndian.Uint16(msg[0:2]) != expectID {
		return nil, 0, false, errors.New("DNS response ID mismatch")
	}
	flags := binary.BigEndian.Uint16(msg[2:4])
	if flags&0x8000 == 0 {
		return nil, 0, false, errors.New("DNS message is not a response")
	}
	truncated = flags&0x0200 != 0
	rcode := flags & 0x000F
	if rcode != 0 {
		return nil, 0, truncated, fmt.Errorf("DNS rcode %d", rcode)
	}

	qdCount := int(binary.BigEndian.Uint16(msg[4:6]))
	anCount := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12

	for range qdCount {
		var ok bool
		off, ok = skipDNSName(msg, off)
		if !ok || off+4 > len(msg) {
			return nil, 0, truncated, errors.New("malformed DNS question")
		}
		off += 4 // QTYPE + QCLASS
	}

	bestPrio := uint16(math.MaxUint16)
	var bestECH []byte
	var bestTTL uint32
	found := false

	for range anCount {
		var ok bool
		off, ok = skipDNSName(msg, off)
		if !ok || off+10 > len(msg) {
			return nil, 0, truncated, errors.New("malformed DNS answer")
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		rclass := binary.BigEndian.Uint16(msg[off+2 : off+4])
		rttl := binary.BigEndian.Uint32(msg[off+4 : off+8])
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			return nil, 0, truncated, errors.New("truncated DNS answer RDATA")
		}
		rdata := msg[off : off+rdlen]
		off += rdlen

		if (rtype != dnsTypeHTTPS && rtype != dnsTypeSVCB) || rclass != dnsClassIN {
			continue
		}
		prio, echVal, ok := extractSVCBECH(rdata)
		if !ok {
			continue
		}
		if !found || prio < bestPrio {
			bestPrio = prio
			bestECH = echVal
			bestTTL = rttl
			found = true
		}
	}

	if !found {
		return nil, 0, truncated, errors.New("no ECH config found in DNS HTTPS records")
	}
	out := make([]byte, len(bestECH))
	copy(out, bestECH)
	return out, time.Duration(bestTTL) * time.Second, truncated, nil
}

// skipUncompressedDNSName skips a wire-format DNS name that MUST NOT use
// compression pointers (required for SVCB/HTTPS TargetName by RFC 9460 §2.2).
func skipUncompressedDNSName(msg []byte, off int) (int, bool) {
	for off < len(msg) {
		l := int(msg[off])
		if l == 0 {
			return off + 1, true
		}
		if l&0xC0 != 0 {
			return 0, false
		}
		off += 1 + l
	}
	return 0, false
}

// extractSVCBECH parses an RFC 9460 SVCB/HTTPS RDATA and returns the priority
// and ECHConfigList slice (SvcParam key 5) for ServiceMode records (priority > 0).
func extractSVCBECH(rdata []byte) (prio uint16, echVal []byte, ok bool) {
	if len(rdata) < 3 {
		return 0, nil, false
	}
	prio = binary.BigEndian.Uint16(rdata[0:2])
	if prio == 0 {
		// AliasMode carries no SvcParams.
		return 0, nil, false
	}
	off, valid := skipUncompressedDNSName(rdata, 2)
	if !valid {
		return 0, nil, false
	}
	var prevKey uint16
	hasPrev := false
	for off < len(rdata) {
		if off+4 > len(rdata) {
			return 0, nil, false
		}
		key := binary.BigEndian.Uint16(rdata[off : off+2])
		if hasPrev && key <= prevKey {
			// RFC 9460 §2.2: SvcParams MUST appear in strictly increasing key order.
			return 0, nil, false
		}
		prevKey = key
		hasPrev = true
		vlen := int(binary.BigEndian.Uint16(rdata[off+2 : off+4]))
		off += 4
		if off+vlen > len(rdata) {
			return 0, nil, false
		}
		if key == svcbParamECH && vlen > 0 {
			val := rdata[off : off+vlen]
			if ValidateConfigList(val) == nil {
				echVal = val
			}
		}
		off += vlen
	}
	if len(echVal) == 0 {
		return 0, nil, false
	}
	return prio, echVal, true
}
