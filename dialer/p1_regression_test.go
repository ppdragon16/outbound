package dialer

import (
	"net/url"
	"testing"

	"github.com/daeuniverse/outbound/netproxy"
)

type dummyDialer struct{}

func (*dummyDialer) Dialer(*ExtraOption, netproxy.Dialer) (netproxy.Dialer, error) { return nil, nil }

func TestNewFromLinkPreservesChainedProperties(t *testing.T) {
	FromLinkRegister("testchain1", func(link string) (Dialer, *Property, error) {
		return &dummyDialer{}, &Property{Name: "hop1", Protocol: "p1", Address: "1.1.1.1:443", Link: link}, nil
	})
	FromLinkRegister("testchain2", func(link string) (Dialer, *Property, error) {
		return &dummyDialer{}, &Property{Name: "hop2", Protocol: "p2", Address: "2.2.2.2:443", Link: link}, nil
	})

	dialers, prop, err := NewFromLink("testchain1://a -> testchain2://b")
	if err != nil {
		t.Fatalf("NewFromLink: %v", err)
	}
	if len(dialers) != 2 {
		t.Fatalf("len(dialers) = %d, want 2", len(dialers))
	}
	if prop.Name != "hop1->hop2" || prop.Protocol != "p1->p2" || prop.Address != "1.1.1.1:443->2.2.2.2:443" {
		t.Fatalf("chained property overwritten: %+v", prop)
	}
}

func TestParseSmuxBrutalExplicitFalseAndAutoEnable(t *testing.T) {
	qOff, _ := url.ParseQuery("smux=1&smux_brutal=0&brutal_up=100&brutal_down=100")
	optsOff, err := ParseSmux(qOff, true)
	if err != nil {
		t.Fatal(err)
	}
	if !optsOff.Enabled || optsOff.Brutal {
		t.Fatalf("expected Enabled=true Brutal=false, got %+v", optsOff)
	}

	qAuto, _ := url.ParseQuery("brutal_up=100&brutal_down=100")
	optsAuto, err := ParseSmux(qAuto, true)
	if err != nil {
		t.Fatal(err)
	}
	if !optsAuto.Enabled || !optsAuto.Brutal {
		t.Fatalf("expected Enabled=true Brutal=true from brutal_up/down, got %+v", optsAuto)
	}
}
