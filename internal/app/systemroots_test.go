package app

import (
	"crypto/x509"
	"errors"
	"strings"
	"testing"

	smerr "github.com/autarquico/supermgmt/internal/errors"
)

func TestSystemRootsReturnsThePool(t *testing.T) {
	want := x509.NewCertPool()
	got, err := SystemRoots(func() (*x509.CertPool, error) { return want, nil }).Load()
	if err != nil || got != want {
		t.Fatalf("pool = %v, err = %v", got, err)
	}
}

func TestSystemRootsLoadFailureIsCapabilityUnavailableNamingTheCause(t *testing.T) {
	_, err := SystemRoots(func() (*x509.CertPool, error) { return nil, errors.New("no bundle") }).Load()
	var e *smerr.Error
	if !errors.As(err, &e) || e.Code != smerr.CodeCapabilityUnavailable || !strings.Contains(err.Error(), "no bundle") {
		t.Fatalf("err = %v", err)
	}
}

func TestSystemRootsNilPoolIsRefused(t *testing.T) {
	pool, err := SystemRoots(func() (*x509.CertPool, error) { return nil, nil }).Load()
	var e *smerr.Error
	if pool != nil || !errors.As(err, &e) || e.Code != smerr.CodeCapabilityUnavailable {
		t.Fatalf("pool = %v, err = %v", pool, err)
	}
}
