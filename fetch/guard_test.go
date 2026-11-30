package fetch_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/tpm2-trust/tpm2-verifier/fetch"
)

func TestPublic(t *testing.T) {
	for _, a := range []string{"8.8.8.8", "93.184.215.14", "2606:4700::6810:84e5", "::ffff:8.8.8.8", "64:ff9b::808:808"} {
		if !fetch.Public(netip.MustParseAddr(a)) {
			t.Errorf("%s: not public", a)
		}
	}
	for _, a := range []string{
		"127.0.0.1", "::1", "0.0.0.0", "::", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254",
		"fe80::1", "fd00::1", "fc00::1", "100.64.0.1", "192.0.0.1", "198.18.0.1", "240.0.0.1", "255.255.255.255",
		"224.0.0.1", "ff02::1", "::ffff:127.0.0.1", "::ffff:169.254.169.254", "64:ff9b::a9fe:a9fe", "64:ff9b::7f00:1",
	} {
		if fetch.Public(netip.MustParseAddr(a)) {
			t.Errorf("%s: public", a)
		}
	}
}

// A certificate's URL, or a redirect, never reaches the machine itself or its
// network, unless the Fetcher is made for that.
func TestPrivateNetworksRefused(t *testing.T) {
	var internal atomic.Int32
	in := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { internal.Add(1) }))
	defer in.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, in.URL+"/latest/meta-data", http.StatusFound)
	}))
	defer redirect.Close()

	f := fetch.New()
	for _, u := range []string{in.URL + "/a.crt", redirect.URL + "/a.crt", "http://169.254.169.254/latest/meta-data", "http://[::1]:1/a.crl"} {
		if _, err := f.FetchCertificates(ctx, u); !errors.Is(err, fetch.ErrNotPublic) {
			t.Errorf("%s: %v, not ErrNotPublic", u, err)
		}
	}
	if n := internal.Load(); n != 0 {
		t.Fatalf("the internal server was reached %d times", n)
	}
	// Allowed, the redirect is followed to the internal server.
	if _, err := fetch.New(fetch.WithPrivateNetworks(true)).FetchCertificates(ctx, redirect.URL+"/a.crt"); errors.Is(err, fetch.ErrNotPublic) || internal.Load() != 1 {
		t.Fatalf("with private networks: %v, %d requests", err, internal.Load())
	}
}

func TestRedirectsBounded(t *testing.T) {
	var loop *httptest.Server
	loop = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, loop.URL+r.URL.Path+"x", http.StatusFound)
	}))
	defer loop.Close()
	ftp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "ftp://example.org/a.crt", http.StatusFound)
	}))
	defer ftp.Close()
	f := fetch.New(fetch.WithPrivateNetworks(true))
	if _, err := f.FetchCertificates(ctx, loop.URL+"/a"); err == nil {
		t.Error("an endless redirect followed")
	}
	if _, err := f.FetchCertificates(ctx, ftp.URL+"/a"); err == nil {
		t.Error("a redirect to ftp followed")
	}
}
