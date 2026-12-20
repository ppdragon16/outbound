//go:build !windows

package cert

import (
	"crypto/x509"
	"sync"
)

var (
	sysCertOnce sync.Once
	sysCertPool *x509.CertPool
	sysCertErr  error
)

func GetSystemCertPool() (*x509.CertPool, error) {
	sysCertOnce.Do(func() {
		sysCertPool, sysCertErr = x509.SystemCertPool()
	})
	return sysCertPool, sysCertErr
}
