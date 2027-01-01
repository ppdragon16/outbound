package dialer

import (
	"fmt"
	"time"

	"github.com/daeuniverse/outbound/common/tlscert"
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
	TLS                 tlscert.Options
}

// EffectiveFingerprint returns fp if non-empty, otherwise option.UtlsImitate.
func (o *ExtraOption) EffectiveFingerprint(fp string) string {
	if fp != "" {
		return fp
	}
	if o != nil {
		return o.UtlsImitate
	}
	return ""
}

// WithFingerprint returns a copy of o configured to use uTLS with fp, or o
// unchanged when fp is empty.
func (o *ExtraOption) WithFingerprint(fp string) *ExtraOption {
	if fp == "" {
		return o
	}
	var cp ExtraOption
	if o != nil {
		cp = *o
	}
	cp.TlsImplementation = "utls"
	cp.UtlsImitate = fp
	return &cp
}

// WithoutTLSFragment returns a copy of o with TlsFragment disabled, or o
// unchanged when TlsFragment is already false (or o is nil).
func (o *ExtraOption) WithoutTLSFragment() *ExtraOption {
	if o == nil || !o.TlsFragment {
		return o
	}
	cp := *o
	cp.TlsFragment = false
	return &cp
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
