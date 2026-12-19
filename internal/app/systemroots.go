package app

import (
	"crypto/x509"
	"fmt"

	smerr "github.com/autarquico/supermgmt/internal/errors"
)

// SystemRoots loads the host's trusted roots. A failure, or a nil pool, is
// CAPABILITY_UNAVAILABLE: an empty pool is never substituted, since trusting
// nothing and trusting the wrong thing both hide the cause.
type SystemRoots func() (*x509.CertPool, error)

// Load returns the system pool or the typed error naming why there is none.
func (r SystemRoots) Load() (*x509.CertPool, error) {
	if r == nil {
		r = x509.SystemCertPool
	}
	pool, err := r()
	if err != nil {
		return nil, smerr.Wrap(err, smerr.CodeCapabilityUnavailable, "", fmt.Sprintf("the system certificate roots cannot be loaded: %v", err))
	}
	if pool == nil {
		return nil, smerr.New(smerr.CodeCapabilityUnavailable, "", "the system certificate roots cannot be loaded: no pool available")
	}
	return pool, nil
}
