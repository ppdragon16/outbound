package trojan

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"github.com/daeuniverse/outbound/dialer"
	"github.com/daeuniverse/outbound/netproxy"
	"github.com/daeuniverse/outbound/protocol/direct"
	"github.com/daeuniverse/outbound/protocol/socks5"
	_ "github.com/daeuniverse/outbound/protocol/trojanc"
	"github.com/daeuniverse/outbound/transport/smux"
	"golang.org/x/net/http2"
)

type trH2Conn struct {
	r      io.ReadCloser
	w      http.ResponseWriter
	fl     http.Flusher
	closed bool
}

func (c *trH2Conn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *trH2Conn) Write(p []byte) (int, error) {
	if c.closed {
		return 0, net.ErrClosed
	}
	n, err := c.w.Write(p)
	if err == nil {
		c.fl.Flush()
	}
	return n, err
}
func (c *trH2Conn) Close() error                     { c.closed = true; return c.r.Close() }
func (c *trH2Conn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *trH2Conn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *trH2Conn) SetDeadline(time.Time) error      { return nil }
func (c *trH2Conn) SetReadDeadline(time.Time) error  { return nil }
func (c *trH2Conn) SetWriteDeadline(time.Time) error { return nil }

func startTrojanH2MuxPadServer(t *testing.T, host, password string) string {
	t.Helper()
	cert := makeTrSelfSignedCert(t, host)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	tlsLn := tls.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{cert}})
	sum := sha256.Sum224([]byte(password))
	wantHash := hex.EncodeToString(sum[:])

	go func() {
		for {
			c, err := tlsLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				hdr := make([]byte, 56+2+1+1)
				if _, err := io.ReadFull(conn, hdr); err != nil {
					return
				}
				if string(hdr[:56]) != wantHash || hdr[56] != '\r' || hdr[57] != '\n' || hdr[58] != 1 {
					return
				}
				if hdr[59] == 3 { // domain name (sp.mux.sing-box.arpa:444)
					var l [1]byte
					if _, err := io.ReadFull(conn, l[:]); err != nil {
						return
					}
					if _, err := io.CopyN(io.Discard, conn, int64(l[0])+4); err != nil {
						return
					}
				}
				// Read sing-mux Version1 header: [1, proto=2, pad=1, padLen(2), pad]
				var mh [5]byte
				if _, err := io.ReadFull(conn, mh[:]); err != nil {
					return
				}
				if mh[0] != 1 || mh[1] != 2 || mh[2] != 1 {
					return
				}
				padLen := int(binary.BigEndian.Uint16(mh[3:5]))
				if _, err := io.CopyN(io.Discard, conn, int64(padLen)); err != nil {
					return
				}
				// Unwrap Version1 padding (first 16 frames in each direction).
				pc := newTestPaddingUnwrap(conn)
				var h2s http2.Server
				h2s.ServeConn(pc, &http2.ServeConnOpts{
					Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						w.WriteHeader(http.StatusOK)
						fl := w.(http.Flusher)
						fl.Flush()
						sc := &trH2Conn{r: r.Body, w: w, fl: fl}
						defer sc.Close()
						var fb [2]byte
						if _, err := io.ReadFull(sc, fb[:]); err != nil {
							return
						}
						var atyp [1]byte
						if _, err := io.ReadFull(sc, atyp[:]); err != nil {
							return
						}
						switch atyp[0] {
						case 1:
							if _, err := io.CopyN(io.Discard, sc, 6); err != nil {
								return
							}
						case 3:
							var l [1]byte
							if _, err := io.ReadFull(sc, l[:]); err != nil {
								return
							}
							if _, err := io.CopyN(io.Discard, sc, int64(l[0])+2); err != nil {
								return
							}
						case 4:
							if _, err := io.CopyN(io.Discard, sc, 18); err != nil {
								return
							}
						default:
							return
						}
						// sing-mux sends 1-byte statusSuccess before stream data.
						if _, err := sc.Write([]byte{0}); err != nil {
							return
						}
						if binary.BigEndian.Uint16(fb[:])&1 != 0 { // UDP
							var h [32]byte
							ap, alen, err := socks5.ReadAddrPortBuf(sc, h[:])
							if err != nil {
								return
							}
							if _, err := io.ReadFull(sc, h[alen:alen+2]); err != nil {
								return
							}
							plen := int(binary.BigEndian.Uint16(h[alen : alen+2]))
							pay := make([]byte, plen)
							if _, err := io.ReadFull(sc, pay); err != nil {
								return
							}
							ohl := socks5.PutAddrPortLen(h[:], ap, uint16(plen))
							_, _ = sc.Write(append(h[:ohl], pay...))
							return
						}
						_, _ = io.Copy(sc, sc)
					}),
				})
			}(c)
		}
	}()
	return ln.Addr().String()
}

type testPaddingUnwrap struct {
	net.Conn
	rp, wp, rRem, pRem int
}

func newTestPaddingUnwrap(c net.Conn) net.Conn { return &testPaddingUnwrap{Conn: c} }

func (c *testPaddingUnwrap) Read(p []byte) (int, error) {
	for {
		if c.rRem > 0 {
			if len(p) > c.rRem {
				p = p[:c.rRem]
			}
			n, err := c.Conn.Read(p)
			c.rRem -= n
			return n, err
		}
		if c.pRem > 0 {
			n, err := io.CopyN(io.Discard, c.Conn, int64(c.pRem))
			c.pRem -= int(n)
			if err != nil {
				return 0, err
			}
			continue
		}
		if c.rp < 16 {
			var h [4]byte
			if _, err := io.ReadFull(c.Conn, h[:]); err != nil {
				return 0, err
			}
			c.rRem = int(binary.BigEndian.Uint16(h[0:2]))
			c.pRem = int(binary.BigEndian.Uint16(h[2:4]))
			c.rp++
			continue
		}
		return c.Conn.Read(p)
	}
}

func (c *testPaddingUnwrap) Write(p []byte) (int, error) {
	if c.wp >= 16 {
		return c.Conn.Write(p)
	}
	var h [4]byte
	binary.BigEndian.PutUint16(h[0:2], uint16(len(p)))
	binary.BigEndian.PutUint16(h[2:4], 256)
	buf := make([]byte, 4+len(p)+256)
	copy(buf[:4], h[:])
	copy(buf[4:], p)
	if _, err := c.Conn.Write(buf); err != nil {
		return 0, err
	}
	c.wp++
	return len(p), nil
}

func TestTrojanH2MuxPaddingRoundTripAndE2E(t *testing.T) {
	// URL parse/export round-trip.
	orig := "trojan://pw@example.com:443?sni=example.com&smux=h2mux&smux_padding=1&mux_concurrency=16&smux_brutal=1&brutal_up=50&brutal_down=100mbps#t-mux"
	tr, err := ParseTrojanURL(orig)
	if err != nil {
		t.Fatal(err)
	}
	if !tr.Smux.Enabled || tr.Smux.Protocol != "h2mux" || !tr.Smux.Padding || tr.Smux.Concurrency != 16 || !tr.Smux.Brutal {
		t.Fatalf("unexpected Smux options: %+v", tr.Smux)
	}
	reparsed, err := ParseTrojanURL(tr.ExportToURL())
	if err != nil || reparsed.Smux != tr.Smux {
		t.Fatalf("round-trip mismatch: %+v err=%v", reparsed, err)
	}

	const host, pw = "example.com", "tr-mux-pw"
	addr := startTrojanH2MuxPadServer(t, host, pw)

	for _, tc := range []struct {
		name string
		link string
	}{
		{"inline", "trojan://" + pw + "@" + addr + "?sni=" + host + "&allowInsecure=1&smux=h2mux&smux_padding=1"},
		{"chained", "trojan://" + pw + "@" + addr + "?sni=" + host + "&allowInsecure=1 -> h2mux://?padding=1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ds, _, err := dialer.NewFromLink(tc.link)
			if err != nil {
				t.Fatal(err)
			}
			var cur netproxy.Dialer = direct.Direct
			for _, hop := range ds {
				cur, err = hop.Dialer(&dialer.ExtraOption{}, cur)
				if err != nil {
					t.Fatal(err)
				}
			}
			defer cur.Disconnect()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()

			// TCP
			c, err := cur.DialContext(ctx, "tcp", "1.2.3.4:80")
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			msg := []byte("hello-trojan-h2mux-padding")
			if _, err := c.Write(msg); err != nil {
				t.Fatal(err)
			}
			got := make([]byte, len(msg))
			if _, err := io.ReadFull(c, got); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(got, msg) {
				t.Fatalf("got %q want %q", got, msg)
			}

			// UDP
			pc, err := cur.ListenPacket(ctx, "8.8.8.8:53")
			if err != nil {
				t.Fatal(err)
			}
			defer pc.Close()
			uc := pc.(*smux.UDPConn)
			dst := netip.MustParseAddrPort("8.8.8.8:53")
			umsg := []byte("hello-trojan-mux-udp")
			if _, err := uc.WriteToAddrPort(umsg, dst); err != nil {
				t.Fatal(err)
			}
			ubuf := make([]byte, 128)
			n, gotAP, err := uc.ReadFromAddrPort(ubuf)
			if err != nil || gotAP != dst || !bytes.Equal(ubuf[:n], umsg) {
				t.Fatalf("UDP got (%v, %q, %v)", gotAP, ubuf[:n], err)
			}
		})
	}
}
