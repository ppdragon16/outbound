package shadowtls

import (
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"time"

	utls "github.com/refraction-networking/utls"

	"github.com/daeuniverse/outbound/common/tlscert"
	tlsx "github.com/daeuniverse/outbound/transport/tls"
)

// Config assembles a ShadowTLS v2 or v3 client.
type Config struct {
	Password string
	Version  int
	Sni      string
	// Fingerprint is a utls ClientHello fingerprint name (e.g. "chrome").
	// An empty name defaults to "chrome".
	Fingerprint    string
	ALPN           []string
	AllowInsecure  bool
	StrictMode     bool
	PassthroughUdp bool
	Fragment       tlsx.FragmentConfig
	TLS            tlscert.Options
	compiledTLS    *tlscert.Compiled
}

func validateConfig(cfg Config) (*utls.ClientHelloID, error) {
	if cfg.Version != 2 && cfg.Version != 3 {
		return nil, fmt.Errorf("shadow-tls: unsupported protocol version %d (supported: 2, 3)", cfg.Version)
	}
	if cfg.Password == "" {
		return nil, errors.New("shadow-tls: password is required")
	}
	fingerprint := cfg.Fingerprint
	if fingerprint == "" {
		fingerprint = "chrome"
	}
	clientHelloID, err := tlsx.NameToUtlsClientHelloID(fingerprint)
	if err != nil {
		return nil, fmt.Errorf("shadow-tls: %w", err)
	}
	return clientHelloID, nil
}

// NewConn performs the ShadowTLS v2 or v3 handshake on conn and returns the
// authenticated stream.
//
// Unlike mihomo, which hooks a session-id generator into its tls fork, the
// upstream utls ClientHello is mutated in place for v3: build the handshake
// state, inject the HMAC into the 32-byte session ID, and re-marshal.
func NewConn(ctx context.Context, conn net.Conn, cfg Config) (net.Conn, error) {
	clientHelloID, err := validateConfig(cfg)
	if err != nil {
		return nil, err
	}
	return newConnWithID(ctx, conn, cfg, *clientHelloID)
}

func newConnWithID(ctx context.Context, conn net.Conn, cfg Config, clientHelloID utls.ClientHelloID) (net.Conn, error) {
	if conn == nil {
		return nil, errors.New("shadow-tls: nil conn")
	}

	tlsConfig := &utls.Config{
		ServerName:         cfg.Sni,
		InsecureSkipVerify: cfg.AllowInsecure,
		MinVersion:         utls.VersionTLS12,
		// A ClientSessionCache would resume sessions and skip the fresh
		// random session id v3 requires (and complicate v2 hashing), so leave it nil.
	}
	if len(cfg.ALPN) > 0 {
		tlsConfig.NextProtos = cfg.ALPN
	}
	if cfg.compiledTLS != nil {
		cfg.compiledTLS.ApplyToUTLS(tlsConfig)
	} else if err := tlscert.ApplyUTLS(tlsConfig, cfg.TLS); err != nil {
		return nil, err
	}

	// Fragment only during the TLS handshake using TCP-level chunk splitting so
	// ShadowTLS servers that parse a single ClientHello record still verify it.
	// Post-handshake framing wraps conn directly.
	hsConn := wrapHandshakeFragment(ctx, conn, cfg.Fragment)
	if cfg.Version == 2 {
		return newConnV2(ctx, conn, hsConn, tlsConfig, clientHelloID, cfg)
	}
	return newConnV3(ctx, conn, hsConn, tlsConfig, clientHelloID, cfg)
}

func newConnV2(ctx context.Context, conn, hsConn net.Conn, tlsConfig *utls.Config, clientHelloID utls.ClientHelloID, cfg Config) (net.Conn, error) {
	hashConn := newHashReadConn(hsConn, cfg.Password)
	defer hashConn.releaseFrame()
	uconn, err := tlsx.NewUClient(hashConn, tlsConfig, clientHelloID)
	if err != nil {
		return nil, fmt.Errorf("shadow-tls: %w", err)
	}
	handshakeOK := false
	defer func() {
		if !handshakeOK {
			_ = uconn.Close()
		}
	}()
	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("shadow-tls: %w", err)
	}
	handshakeHMAC := hashConn.sum8()
	// Detach hashReadConn before closing uconn so utls recycles its pooled
	// buffers without sending close_notify or closing conn.
	hashConn.detach()
	_ = uconn.Close()
	handshakeOK = true
	return newV2ClientConn(conn, handshakeHMAC), nil
}

func newConnV3(ctx context.Context, conn, hsConn net.Conn, tlsConfig *utls.Config, clientHelloID utls.ClientHelloID, cfg Config) (net.Conn, error) {
	clientHelloID = tlsx.PinRandomizedTLS13(clientHelloID)
	pwBytes := []byte(cfg.Password)
	stream := newStreamWrapper(hsConn, pwBytes)
	defer stream.releaseFrame()
	var uconn *utls.UConn
	if len(cfg.ALPN) > 0 {
		var err error
		uconn, err = tlsx.NewUClient(stream, tlsConfig, clientHelloID)
		if err != nil {
			return nil, fmt.Errorf("shadow-tls: %w", err)
		}
	} else {
		uconn = utls.UClient(stream, tlsConfig, clientHelloID)
	}
	handshakeOK := false
	defer func() {
		if !handshakeOK {
			_ = uconn.Close()
		}
	}()
	// BuildHandshakeState (not the ...WithoutSession variant): only the full
	// build sets clientHelloBuildStatus = BuildByUtls. Without it, the
	// handshake transparently rebuilds the ClientHello and the injected
	// session id would be lost.
	if err := uconn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("shadow-tls: build ClientHello: %w", err)
	}
	hello := uconn.HandshakeState.Hello
	if len(hello.SessionId) != tlsSessionIDSize {
		hello.SessionId = make([]byte, tlsSessionIDSize)
		// Keep hello.Raw consistent with the resized session id so
		// generateSessionID HMACs the exact ClientHello layout that is sent.
		if err := uconn.MarshalClientHelloNoECH(); err != nil {
			return nil, fmt.Errorf("shadow-tls: marshal ClientHello: %w", err)
		}
	}
	if err := generateSessionID(pwBytes, hello.Raw, hello.SessionId); err != nil {
		return nil, fmt.Errorf("shadow-tls: %w", err)
	}
	// HandshakeContext unconditionally rebuilds hello.Raw from hello.SessionId
	// and uconn.Extensions before sending, so no extra pre-marshal is needed.
	if err := uconn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("shadow-tls: %w", err)
	}

	isTLS13, authorized, serverRandom, handshakeHMAC := stream.Authorized()
	if serverRandom == nil {
		return nil, errors.New("shadow-tls: traffic hijacked, no ServerHello")
	}
	isTLS13 = isTLS13 && uconn.ConnectionState().Version == utls.VersionTLS13
	if cfg.StrictMode && !isTLS13 {
		return nil, errors.New("shadow-tls: TLS 1.3 is not supported")
	}
	if !authorized {
		return nil, errors.New("shadow-tls: traffic hijacked, handshake not authorized")
	}
	hmacAdd := hmac.New(sha1.New, pwBytes)
	hmacReset(hmacAdd, serverRandom, 'C')
	hmacVerify := hmac.New(sha1.New, pwBytes)
	hmacReset(hmacVerify, serverRandom, 'S')
	// Detach streamWrapper before closing uconn so utls recycles its pooled
	// ClientHello/rawInput buffers without writing close_notify or closing conn.
	stream.detach()
	_ = uconn.Close()
	handshakeOK = true
	return newVerifiedConn(conn, hmacAdd, hmacVerify, handshakeHMAC), nil
}

// handshakeFragmentConn splits a ClientHello handshake record across multiple
// TCP Write calls while keeping it as a single TLS record on the wire so
// ShadowTLS v2/v3 servers that verify one ClientHello record still succeed.
type handshakeFragmentConn struct {
	net.Conn
	ctx context.Context
	fc  tlsx.FragmentConfig
}

func wrapHandshakeFragment(ctx context.Context, conn net.Conn, fc tlsx.FragmentConfig) net.Conn {
	if !fc.Enabled {
		return conn
	}
	return &handshakeFragmentConn{Conn: conn, ctx: ctx, fc: fc}
}

func randBetweenInt64(lo, hi int64) int64 {
	if hi <= lo {
		return lo
	}
	span := uint64(hi) - uint64(lo)
	if span == ^uint64(0) {
		return int64(uint64(lo) + rand.Uint64())
	}
	return int64(uint64(lo) + rand.Uint64N(span+1))
}

func (f *handshakeFragmentConn) Write(b []byte) (int, error) {
	if len(b) <= tlsHeaderSize || b[0] != handshake || b[tlsHeaderSize] != clientHello {
		return f.Conn.Write(b)
	}
	total := 0
	var timer *time.Timer
	defer func() {
		if timer != nil {
			timer.Stop()
		}
	}()
	for len(b) > 0 {
		step := int(randBetweenInt64(f.fc.MinLength, f.fc.MaxLength))
		if step < 1 {
			step = 1
		}
		if step > len(b) {
			step = len(b)
		}
		n, err := f.Conn.Write(b[:step])
		total += n
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, io.ErrShortWrite
		}
		b = b[n:]
		if len(b) > 0 && f.fc.MaxInterval > 0 {
			d := randBetweenInt64(f.fc.MinInterval, f.fc.MaxInterval)
			if d > 0 {
				dur := time.Duration(d) * time.Millisecond
				if f.ctx != nil && f.ctx.Done() != nil {
					if timer == nil {
						timer = time.NewTimer(dur)
					} else {
						timer.Reset(dur)
					}
					select {
					case <-timer.C:
					case <-f.ctx.Done():
						timer.Stop()
						return total, f.ctx.Err()
					}
				} else {
					time.Sleep(dur)
				}
			}
		}
	}
	return total, nil
}
