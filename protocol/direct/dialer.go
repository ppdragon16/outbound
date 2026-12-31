package direct

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/daeuniverse/outbound/common"
	"github.com/daeuniverse/outbound/common/ech"
	"github.com/daeuniverse/outbound/netproxy"
)

// Direct is the default direct dialer. It is initialized here so callers
// that use the package without InitDirectDialers (standalone tests, tools)
// get a working zero-option dialer instead of a nil interface that panics on
// first use; InitDirectDialers replaces it with the process-wide options
// (fallback DNS, mptcp, fwmark) during daemon startup.
var Direct netproxy.Dialer = NewDirectDialer(Option{})

// TfoDirect is the TCP-Fast-Open variant of Direct, initialized alongside it
// by InitDirectDialers (or as a zero-option dialer before that). Callers use
// it only for first-hop node connections whose configuration opted into TFO;
// every other use keeps Direct.
var TfoDirect netproxy.Dialer = NewDirectDialer(Option{TFO: true})

func InitDirectDialers(fallbackDNS string, mptcp bool, mark int) {
	Direct = NewDirectDialer(Option{FallbackDNS: fallbackDNS, Mptcp: mptcp, Mark: mark})
	TfoDirect = NewDirectDialer(Option{FallbackDNS: fallbackDNS, Mptcp: mptcp, Mark: mark, TFO: true})
	ech.SetDefaultDialer(Direct.DialContext)
	ech.SetDefaultDNS(fallbackDNS)
}

type Option struct {
	FallbackDNS string
	Mptcp       bool
	Mark        int
	CacheTTL    time.Duration
	// TFO enables TCP Fast Open on TCP dials (Linux only; TCP_FASTOPEN_CONNECT).
	// The connection establishment is deferred to the first write, which rides
	// the SYN. Requires the server side to have TFO enabled on its listener.
	TFO bool
}

type directDialer struct {
	resolver         *net.Resolver
	fallbackResolver *net.Resolver
	dialer           *net.Dialer
	listenConfig     net.ListenConfig
	option           Option
	dnsCache         map[string]*dnsCacheEntry // keyed by "host:port"
	dnsCacheMu       sync.RWMutex
}

type dnsCacheEntry struct {
	ips      []string // remaining "ip:port" addrs to try; ips[0] is next
	expireAt time.Time
}

func NewDirectDialer(option Option) netproxy.Dialer {
	if option.CacheTTL == 0 {
		option.CacheTTL = 30 * time.Minute
	}
	resolver := createResolver(option.Mark, "")
	// createResolver(mark, "") is the system DNS view, so an unset
	// fallback_resolver must not become a second, identical resolution leg:
	// the field means "the configured fallback resolver" and stays nil without
	// one, whatever the mark is.
	var fallbackResolver *net.Resolver
	if option.FallbackDNS != "" {
		fallbackResolver = createResolver(option.Mark, option.FallbackDNS)
	}
	dialer := &net.Dialer{Resolver: resolver}
	if option.Mptcp {
		dialer.SetMultipathTCP(true)
	}
	if option.Mark != 0 || option.TFO {
		control := func(network, _ string, c syscall.RawConn) (err error) {
			if option.Mark != 0 {
				err = netproxy.SoMarkControl(c, option.Mark)
				if err != nil {
					return err
				}
			}
			if option.TFO && strings.HasPrefix(network, "tcp") {
				return netproxy.TfoControl(c)
			}
			return nil
		}
		dialer.Control = control
	}

	var listenConfig net.ListenConfig
	if option.Mark != 0 {
		listenConfig.Control = func(_, _ string, c syscall.RawConn) error {
			return netproxy.SoMarkControl(c, option.Mark)
		}
	}

	return &directDialer{
		resolver:         resolver,
		fallbackResolver: fallbackResolver,
		dialer:           dialer,
		listenConfig:     listenConfig,
		option:           option,
		dnsCache:         make(map[string]*dnsCacheEntry),
	}
}

func createResolver(mark int, dnsAddress string) *net.Resolver {
	if mark == 0 && dnsAddress == "" {
		return nil
	}

	var dialer net.Dialer
	if mark != 0 {
		dialer.Control = func(_, _ string, c syscall.RawConn) error {
			return netproxy.SoMarkControl(c, mark)
		}
	}
	return &net.Resolver{
		PreferGo: true,
		Dial: func(ctx context.Context, network, address string) (net.Conn, error) {
			if dnsAddress != "" {
				return dialer.DialContext(ctx, network, dnsAddress)
			}
			return dialer.DialContext(ctx, network, address)
		},
	}
}

func (d *directDialer) Alive() bool {
	return true
}

func (d *directDialer) Connect() error {
	return nil
}

func (d *directDialer) Disconnect() error {
	return nil
}

// DialContext dials a network address. If the address is a domain name, it
// resolves all IPs and races them concurrently (happy-eyeballs) until one
// succeeds. The winning IP is cached first so subsequent calls prefer it
// (important for mux and for consistency with connectivity checks).
func (d *directDialer) DialContext(ctx context.Context, network, addr string) (c net.Conn, err error) {
	if network != "tcp" && network != "udp" {
		return nil, fmt.Errorf("%w: %v", netproxy.UnsupportedTunnelTypeError, network)
	}

	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	// If the host is already an IP, dial directly — no DNS needed.
	if common.CouldBeIP(host) {
		if _, err := netip.ParseAddr(host); err == nil {
			return d.dialer.DialContext(ctx, network, addr)
		}
	}

	return d.dialDomain(ctx, network, addr)
}

// dialDomain tries to dial addr (a "host:port" string). Phase 1 races the
// cached IPs; if they all fail the cache is invalidated and Phase 2
// re-resolves DNS.
func (d *directDialer) dialDomain(ctx context.Context, network, addr string) (net.Conn, error) {
	d.dnsCacheMu.RLock()
	entry, ok := d.dnsCache[addr]
	d.dnsCacheMu.RUnlock()

	if ok {
		if time.Now().Before(entry.expireAt) {
			conn, err := d.tryCachedIPs(ctx, network, addr, entry)
			if err == nil {
				return conn, nil
			}
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
		}
		d.invalidateCache(addr)
	}
	return d.resolveAndDial(ctx, network, addr)
}

// happyEyeballsDelay is the RFC 8305 stagger before falling back to secondary
// cached IPs when ips[0] (the previously winning IP) has not connected yet.
const happyEyeballsDelay = 200 * time.Millisecond

var happyEyeballsTimerPool sync.Pool

func getHappyEyeballsTimer(d time.Duration) *time.Timer {
	if t, ok := happyEyeballsTimerPool.Get().(*time.Timer); ok {
		t.Reset(d)
		return t
	}
	return time.NewTimer(d)
}

func putHappyEyeballsTimer(t *time.Timer) {
	if !t.Stop() {
		select {
		case <-t.C:
		default:
		}
	}
	happyEyeballsTimerPool.Put(t)
}

// tryCachedIPs prefers entry.ips[0] (the last winning IP) to avoid spawning
// redundant parallel connections and taking dnsCacheMu.Lock() on every dial.
// If ips[0] fails or takes longer than happyEyeballsDelay, the remaining cached
// IPs are raced concurrently and the cache is updated only when a different IP wins.
func (d *directDialer) tryCachedIPs(ctx context.Context, network, addr string, entry *dnsCacheEntry) (net.Conn, error) {
	ips := entry.ips
	if len(ips) == 0 {
		return nil, fmt.Errorf("no cached IP for %s", addr)
	}
	if len(ips) == 1 {
		return d.dialer.DialContext(ctx, network, ips[0])
	}

	type dialRes struct {
		conn net.Conn
		addr string
		err  error
	}
	primaryCtx, primaryCancel := context.WithCancel(ctx)
	primaryCh := make(chan dialRes, 1)
	go func() {
		conn, err := d.dialer.DialContext(primaryCtx, network, ips[0])
		primaryCh <- dialRes{conn: conn, addr: ips[0], err: err}
	}()

	timer := getHappyEyeballsTimer(happyEyeballsDelay)
	select {
	case r := <-primaryCh:
		putHappyEyeballsTimer(timer)
		primaryCancel()
		if r.err == nil {
			// Primary won and TTL is already fresh: skip dnsCacheMu write lock.
			return r.conn, nil
		}
		// Primary failed fast: race remaining cached IPs.
		return d.raceIPs(ctx, network, addr, ips[1:])
	case <-timer.C:
		putHappyEyeballsTimer(timer)
		// Primary still in flight after stagger: race secondary IPs against it.
	case <-ctx.Done():
		putHappyEyeballsTimer(timer)
		primaryCancel()
		go func() {
			if pr := <-primaryCh; pr.conn != nil {
				_ = pr.conn.Close()
			}
		}()
		return nil, ctx.Err()
	}

	fallbackCtx, fallbackCancel := context.WithCancel(ctx)
	fallbackCh := make(chan dialRes, 1)
	go func() {
		conn, winner, err := d.raceIPsNoCache(fallbackCtx, network, ips[1:])
		fallbackCh <- dialRes{conn: conn, addr: winner, err: err}
	}()

	var primaryDone, fallbackDone bool
	var lastErr error
	for !primaryDone || !fallbackDone {
		select {
		case r := <-primaryCh:
			primaryDone = true
			if r.err == nil {
				fallbackCancel()
				primaryCancel()
				if !fallbackDone {
					go func() {
						if fr := <-fallbackCh; fr.conn != nil {
							_ = fr.conn.Close()
						}
					}()
				}
				return r.conn, nil
			}
			lastErr = r.err
		case r := <-fallbackCh:
			fallbackDone = true
			if r.err == nil {
				primaryCancel()
				fallbackCancel()
				if !primaryDone {
					go func() {
						if pr := <-primaryCh; pr.conn != nil {
							_ = pr.conn.Close()
						}
					}()
				}
				d.cacheWinner(addr, r.addr, ips)
				return r.conn, nil
			}
			lastErr = r.err
		case <-ctx.Done():
			primaryCancel()
			fallbackCancel()
			if !primaryDone || !fallbackDone {
				go func(waitPrimary, waitFallback bool) {
					if waitPrimary {
						if pr := <-primaryCh; pr.conn != nil {
							_ = pr.conn.Close()
						}
					}
					if waitFallback {
						if fr := <-fallbackCh; fr.conn != nil {
							_ = fr.conn.Close()
						}
					}
				}(!primaryDone, !fallbackDone)
			}
			return nil, ctx.Err()
		}
	}
	primaryCancel()
	fallbackCancel()
	return nil, lastErr
}

func (d *directDialer) raceIPsNoCache(ctx context.Context, network string, ips []string) (net.Conn, string, error) {
	type dialResult struct {
		conn net.Conn
		addr string
	}
	outcome, err := common.Race(ctx, ips, func(ctx context.Context, s string) (dialResult, error) {
		conn, err := d.dialer.DialContext(ctx, network, s)
		if err != nil {
			return dialResult{}, err
		}
		return dialResult{conn: conn, addr: s}, nil
	}, func(r dialResult) {
		_ = r.conn.Close()
	})
	if err != nil {
		return nil, "", err
	}
	return outcome.conn, outcome.addr, nil
}

const maxDNSCacheEntries = 4096

func (d *directDialer) putDNSCache(addr string, ordered []string) {
	now := time.Now()
	d.dnsCacheMu.Lock()
	if _, exists := d.dnsCache[addr]; !exists && len(d.dnsCache) >= maxDNSCacheEntries {
		for k, v := range d.dnsCache {
			if now.After(v.expireAt) {
				delete(d.dnsCache, k)
			}
		}
		if len(d.dnsCache) >= maxDNSCacheEntries {
			evict := max(maxDNSCacheEntries/8, 1)
			for k := range d.dnsCache {
				delete(d.dnsCache, k)
				evict--
				if evict == 0 {
					break
				}
			}
		}
	}
	d.dnsCache[addr] = &dnsCacheEntry{
		ips:      ordered,
		expireAt: now.Add(d.option.CacheTTL),
	}
	d.dnsCacheMu.Unlock()
}

func (d *directDialer) cacheWinner(addr, winner string, ips []string) {
	ordered := make([]string, 0, len(ips))
	ordered = append(ordered, winner)
	for _, s := range ips {
		if s != winner {
			ordered = append(ordered, s)
		}
	}
	d.putDNSCache(addr, ordered)
}

// resolveAndDial resolves the host in addr to all IPs and races the dial
// across them.
func (d *directDialer) resolveAndDial(ctx context.Context, network, addr string) (conn net.Conn, err error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}

	ips, err := d.resolveAllIPs(ctx, host)
	if err != nil {
		return nil, err
	}
	for i, ip := range ips {
		ips[i] = net.JoinHostPort(ip, port)
	}

	return d.raceIPs(ctx, network, addr, ips)
}

// raceIPs races the TCP/UDP dial across all candidate ip:port addrs
// concurrently (happy-eyeballs) and caches the winner first, so subsequent
// dials of the same addr prefer the previously-working IP (important for mux
// and connectivity-check consistency).
func (d *directDialer) raceIPs(ctx context.Context, network, addr string, ips []string) (net.Conn, error) {
	conn, winner, err := d.raceIPsNoCache(ctx, network, ips)
	if err != nil {
		return nil, err
	}
	d.cacheWinner(addr, winner, ips)
	return conn, nil
}

// lookupIP resolves host through one resolver. An empty answer is reported as
// an error so a caller racing several resolvers never picks it as the winner.
func lookupIP(ctx context.Context, resolver *net.Resolver, host string) ([]net.IP, error) {
	addrs, err := resolver.LookupIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IP found for domain: %s", host)
	}
	return addrs, nil
}

// resolveLegTimeout bounds each leg of the resolution race on its own, so a
// caller without a deadline and a silently dropping resolver (whose lookups
// retry internally) still gets an answer or a failure instead of hanging; a
// shorter parent deadline wins. It stays above the adapter-level cap in
// resolve.go so the cap, not the leg bound, governs there. (Port of kdae
// 007cdbd8.)
var resolveLegTimeout = 10 * time.Second

// lookupIPBounded is lookupIP with that per-leg bound.
func lookupIPBounded(ctx context.Context, resolver *net.Resolver, host string) ([]net.IP, error) {
	legCtx, cancel := context.WithTimeout(ctx, resolveLegTimeout)
	defer cancel()
	return lookupIP(legCtx, resolver, host)
}

// raceIPLookups resolves host through every resolver concurrently and returns
// the first usable answer. The resolvers are raced instead of tried in order
// because either leg can be blackholed: a sequential preference spends the
// caller's whole resolution budget on the dead leg before the healthy one gets
// a chance, while a race lets whichever leg answers first win.
//
// A losing leg is not awaited, so it cannot delay an answer that is already
// known; it stops on its own because raceCtx is canceled (bounded by the
// resolver's per-attempt deadline) and the buffered channel lets it publish its
// result and exit without a receiver. Failures are joined in resolver order, so
// the system view's diagnosis keeps its position when both legs fail.
func raceIPLookups(ctx context.Context, host string, resolvers []*net.Resolver) ([]net.IP, error) {
	if len(resolvers) == 1 {
		return lookupIPBounded(ctx, resolvers[0], host)
	}

	raceCtx, raceCancel := context.WithCancel(ctx)
	defer raceCancel()

	type result struct {
		leg   int
		addrs []net.IP
		err   error
	}
	// Buffered: a loser must be able to publish after the winner returned.
	results := make(chan result, len(resolvers))
	for i, resolver := range resolvers {
		go func(i int, resolver *net.Resolver) {
			addrs, err := lookupIPBounded(raceCtx, resolver, host)
			results <- result{leg: i, addrs: addrs, err: err}
		}(i, resolver)
	}

	errs := make([]error, len(resolvers))
	for range resolvers {
		select {
		case res := <-results:
			if res.err == nil {
				return res.addrs, nil
			}
			errs[res.leg] = res.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return nil, errors.Join(errs...)
}

// splitIPs orders a resolution answer IPv4 first.
func splitIPs(host string, addrs []net.IP) ([]string, error) {
	if len(addrs) == 0 {
		return nil, fmt.Errorf("no IP found for domain: %s", host)
	}

	var ips []string
	for _, ip := range addrs {
		if ip.To4() != nil {
			ips = append(ips, ip.String())
		}
	}
	for _, ip := range addrs {
		if ip.To4() == nil {
			ips = append(ips, ip.String())
		}
	}
	return ips, nil
}

// resolveAllIPs resolves host to all IP addresses, preferring IPv4 first. The
// system DNS view and the configured fallback resolver are raced, so a
// blackholed system resolver does not hide a healthy fallback resolver.
func (d *directDialer) resolveAllIPs(ctx context.Context, host string) ([]string, error) {
	systemResolver := d.resolver
	if systemResolver == nil {
		systemResolver = net.DefaultResolver
	}
	resolvers := []*net.Resolver{systemResolver}
	if d.fallbackResolver != nil {
		resolvers = append(resolvers, d.fallbackResolver)
	}

	addrs, err := raceIPLookups(ctx, host, resolvers)
	if err != nil {
		return nil, err
	}
	return splitIPs(host, addrs)
}

// ResolveHost resolves host with the package-level Direct dialer's policy: the
// system DNS view raced with the configured fallback resolver, both carrying
// the dae mark when one is configured. Setup-time code that has to resolve a
// hostname rather than dial it (connectivity-check and DNS-upstream addresses)
// gets the same view of DNS as a dial, instead of an unmarked, system-only
// lookup that dae's own ingress may intercept.
func ResolveHost(ctx context.Context, host string) ([]string, error) {
	d, ok := Direct.(*directDialer)
	if !ok {
		return nil, fmt.Errorf("direct: package-level dialer is %T, not a direct dialer", Direct)
	}
	return d.resolveAllIPs(ctx, host)
}

// invalidateCache removes the cached entry for addr.
func (d *directDialer) invalidateCache(addr string) {
	d.dnsCacheMu.Lock()
	delete(d.dnsCache, addr)
	d.dnsCacheMu.Unlock()
}

// TODO: Resolver fallback
func (d *directDialer) ListenPacket(ctx context.Context, _ string) (c net.PacketConn, err error) {
	if d.option.Mark == 0 {
		c, err = net.ListenUDP("udp", nil)
	} else {
		// With mark
		c, err = d.listenConfig.ListenPacket(ctx, "udp", "")
	}
	if err != nil {
		return nil, err
	}
	return &PacketConn{c.(*net.UDPConn)}, nil
}
