// masque-server is a standalone reference MASQUE proxy server (RFC 9298
// CONNECT-UDP + plain HTTP/3 CONNECT) for outbound's masque client. It exists
// because no mainstream proxy core ships a masque *server*; see
// protocol/masque/server for the implementation and its caveats.
package main

import (
	"crypto/tls"
	"flag"
	"log"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/protocol/masque/server"
)

func main() {
	listen := flag.String("listen", ":443", "listen address (UDP for HTTP/3, and TCP when -tcp is enabled)")
	tcpFallback := flag.Bool("tcp", false, "also listen on TCP at -listen for HTTP/2 and HTTP/1.1 MASQUE fallback (TLS; HTTP/2 extended CONNECT-UDP requires GODEBUG=http2xconnect=1)")
	certFile := flag.String("cert", "", "TLS certificate (PEM)")
	keyFile := flag.String("key", "", "TLS private key (PEM)")
	idle := flag.Duration("idle-timeout", 5*time.Minute, "UDP flow idle timeout")
	mtu := flag.Int("mtu", 0, "QUIC Initial packet size (path MTU budget); 0 = safe default 1280, 1452 for 1500-MTU paths")
	cc := flag.String("congestion-control", "", `relay send-direction congestion control: "bbrv3" (default) or "bbr" (BBRv1)`)
	maxStreams := flag.Int64("max-incoming-streams", 4096, `concurrent streams (LAN connections) a client may have open on one connection; quic-go's default of 100 is easily exhausted by a household's worth of concurrent connections, which stalls the client's dials`)
	bandwidth := flag.Uint64("bandwidth", 100, "Brutal target rate in Mbps (only used with -congestion-control brutal)")
	allowTargets := flag.String("allow-targets", "", "comma-separated CIDRs of relayable targets; empty allows all (open relay!)")
	users := map[string]string{}
	flag.Func("auth", "Proxy-Authorization Basic credential in user:pass form (repeatable)", func(v string) error {
		u, p, ok := strings.Cut(v, ":")
		if !ok {
			return errBadAuthFlag
		}
		users[u] = p
		return nil
	})
	verbose := flag.Bool("v", false, "log every relayed target")
	flag.Parse()

	if *certFile == "" || *keyFile == "" {
		log.Fatal("-cert and -key are required")
	}
	cert, err := tls.LoadX509KeyPair(*certFile, *keyFile)
	if err != nil {
		log.Fatalf("load certificate: %v", err)
	}

	var allow func(string, netip.AddrPort) error
	if *allowTargets != "" {
		var filters []netip.Prefix
		for _, entry := range splitComma(*allowTargets) {
			p, err := netip.ParsePrefix(entry)
			if err != nil {
				single, err2 := netip.ParseAddr(entry)
				if err2 != nil {
					log.Fatalf("parse -allow-targets entry %q: %v", entry, err)
				}
				p = netip.PrefixFrom(single, single.BitLen())
			}
			filters = append(filters, p)
		}
		allow = func(_ string, addr netip.AddrPort) error {
			ip := addr.Addr()
			if ip.Is4In6() {
				ip = ip.Unmap()
			}
			for _, p := range filters {
				if p.Contains(ip) {
					return nil
				}
			}
			return errTargetDenied
		}
	}

	logger := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelInfo}))
	if !*verbose {
		logger = slog.New(slog.DiscardHandler)
	}

	log.Printf("masque-server: listen=%s tcp=%v mtu=%d congestion-control=%q bandwidth=%dMbps max-incoming-streams=%d auth-users=%d allow-targets=%v",
		*listen, *tcpFallback, *mtu, *cc, *bandwidth, *maxStreams, len(users), *allowTargets != "")

	srv, err := server.New(server.Config{
		Certificate:        utls.Certificate{Certificate: cert.Certificate, PrivateKey: cert.PrivateKey},
		IdleTimeout:        *idle,
		InitialPacketSize:  *mtu,
		CongestionControl:  *cc,
		Bandwidth:          *bandwidth,
		MaxIncomingStreams: *maxStreams,
		Users:              users,
		AllowTarget:        allow,
		Logger:             logger,
	})
	if err != nil {
		log.Fatalf("build server: %v", err)
	}
	pc, err := net.ListenUDP("udp", udpAddr(*listen))
	if err != nil {
		log.Fatalf("listen %s: %v", *listen, err)
	}
	if !*tcpFallback {
		logger.Info("masque-server listening", "addr", pc.LocalAddr().String(), "proto", "h3")
		if err := srv.Serve(pc); err != nil {
			log.Fatal(err)
		}
		return
	}
	if !strings.Contains(os.Getenv("GODEBUG"), "http2xconnect=1") {
		log.Printf("masque-server: WARNING: -tcp enabled without GODEBUG=http2xconnect=1; HTTP/2 extended CONNECT-UDP will be rejected by Go's HTTP/2 server (HTTP/2 plain CONNECT, HTTP/1.1 CONNECT, and HTTP/1.1 Upgrade: connect-udp still work)")
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		_ = pc.Close()
		log.Fatalf("listen tcp %s: %v", *listen, err)
	}
	logger.Info("masque-server listening", "udp", pc.LocalAddr().String(), "tcp", ln.Addr().String(), "proto", "h3+h2+h1")
	errCh := make(chan error, 2)
	go func() { errCh <- srv.Serve(pc) }()
	go func() { errCh <- srv.ServeTCP(ln) }()
	if err := <-errCh; err != nil {
		_ = srv.Close()
		log.Fatal(err)
	}
}

type errTargetDeniedType struct{}

func (errTargetDeniedType) Error() string { return "target not in -allow-targets" }

var errTargetDenied error = errTargetDeniedType{}

type errBadAuthFlagType struct{}

func (errBadAuthFlagType) Error() string { return "must be in user:pass format" }

var errBadAuthFlag error = errBadAuthFlagType{}

func splitComma(s string) []string {
	var out []string
	start := 0
	for i := 0; i <= len(s); i++ {
		if i == len(s) || s[i] == ',' {
			if i > start {
				out = append(out, s[start:i])
			}
			start = i + 1
		}
	}
	return out
}

func udpAddr(addr string) *net.UDPAddr {
	a, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		log.Fatalf("resolve -listen: %v", err)
	}
	return a
}
