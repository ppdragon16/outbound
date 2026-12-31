package tuic

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/daeuniverse/outbound/pkg/logger"
	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/infra/clientring"
	"github.com/daeuniverse/outbound/protocol/tuic/common"
)

type captureLogger struct {
	mu    sync.Mutex
	warns []string
}

func (c *captureLogger) DebugEnabled() bool        { return false }
func (c *captureLogger) WarnEnabled() bool         { return true }
func (c *captureLogger) Debugf(string, ...any)     {}
func (c *captureLogger) Infof(string, ...any)      {}
func (c *captureLogger) Errorf(string, ...any)     {}
func (c *captureLogger) DebugKV(string, ...string) {}
func (c *captureLogger) WarnKV(string, ...string)  {}
func (c *captureLogger) ErrorKV(string, ...string) {}
func (c *captureLogger) Warnf(format string, args ...any) {
	c.mu.Lock()
	c.warns = append(c.warns, fmt.Sprintf(format, args...))
	c.mu.Unlock()
}

func TestTuicQuicRelayModeWarnsAndFallsBackToNative(t *testing.T) {
	capLog := &captureLogger{}
	prev := logger.Get()
	logger.Set(capLog)
	defer logger.Set(prev)

	d, err := NewDialer(nil, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		User:         "11111111-2222-3333-4444-555555555555",
		Password:     "pass",
		Flags:        protocol.Flags_Tuic_UdpRelayModeQuic,
	})
	if err != nil {
		t.Fatal(err)
	}
	td := d.(*Dialer)
	var ci *clientImpl
	_ = td.clientRing.ring.TryNextContext(context.Background(), func(node *clientring.Node[*clientImpl]) error {
		ci = node.Client
		return errors.New("done")
	})
	if ci == nil {
		t.Fatal("failed to construct tuic clientImpl")
	}
	if ci.ClientOption.UdpRelayMode != common.NATIVE {
		t.Fatalf("UdpRelayMode = %v, want NATIVE", ci.ClientOption.UdpRelayMode)
	}
	capLog.mu.Lock()
	joined := strings.Join(capLog.warns, "\n")
	capLog.mu.Unlock()
	if !strings.Contains(joined, "udp_relay_mode=quic") {
		t.Fatalf("expected warn log mentioning udp_relay_mode=quic, got %q", joined)
	}
}
