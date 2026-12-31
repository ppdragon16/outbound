package dialer

import (
	"fmt"
	"time"

	"github.com/daeuniverse/outbound/netproxy"
)

var (
	UnexpectedFieldErr  = fmt.Errorf("unexpected field")
	InvalidParameterErr = fmt.Errorf("invalid parameters")
)

type ExtraOption struct {
	AllowInsecure       bool
	TlsImplementation   string
	TlsFragment         bool
	TlsFragmentLength   string
	TlsFragmentInterval string
	UtlsImitate         string
	BandwidthMaxTx      string
	BandwidthMaxRx      string
	BandwidthRTT        time.Duration
	UDPHopInterval      time.Duration
	ECHDNS              string
}

type Property struct {
	Name     string
	Address  string
	Protocol string
	Link     string
}

type Dialer interface {
	Dialer(option *ExtraOption, parentDialer netproxy.Dialer) (netproxy.Dialer, error)
}
