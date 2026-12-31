package juicity

import (
	"context"
	"errors"
	"testing"

	"github.com/daeuniverse/outbound/protocol"
	"github.com/daeuniverse/outbound/protocol/infra/clientring"
)

func TestJuicityDialerWiresCWND(t *testing.T) {
	d, err := NewDialer(nil, protocol.Header{
		ProxyAddress: "127.0.0.1:443",
		User:         "11111111-2222-3333-4444-555555555555",
		Password:     "pass",
		Feature1:     "brutal",
		Feature2:     80000000,
	})
	if err != nil {
		t.Fatal(err)
	}
	jd := d.(*Dialer)
	var ci *clientImpl
	_ = jd.clientRing.ring.TryNextContext(context.Background(), func(node *clientring.Node[*clientImpl]) error {
		ci = node.Client
		return errors.New("done")
	})
	if ci == nil {
		t.Fatal("failed to construct juicity clientImpl")
	}
	if ci.ClientOption.CongestionController != "brutal" || ci.ClientOption.CWND != 80000000 {
		t.Fatalf("ClientOption = (cc=%q, cwnd=%d), want (brutal, 80000000)",
			ci.ClientOption.CongestionController, ci.ClientOption.CWND)
	}
}
