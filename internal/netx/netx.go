// Package netx builds the HTTP transport every part of a run shares, so that a
// client certificate and the hosted service's address guard apply everywhere
// and not only in the main request path.
package netx

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"os"
	"syscall"
	"time"

	"github.com/bonny939/trustproof/internal/policy"
)

var carrierNAT = net.IPNet{IP: net.IPv4(100, 64, 0, 0), Mask: net.CIDRMask(10, 32)}

// Internal reports whether an address belongs to a private or special network.
func Internal(ip net.IP) bool {
	return ip == nil || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || carrierNAT.Contains(ip)
}

// Dialer returns a dialer. With publicOnly set it checks the address actually
// being connected to, after DNS, so a public name that resolves to an internal
// address is refused as well.
func Dialer(publicOnly bool) *net.Dialer {
	d := &net.Dialer{Timeout: 15 * time.Second, KeepAlive: 30 * time.Second}
	if publicOnly {
		d.Control = func(_, address string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(address)
			if err != nil {
				return err
			}
			if Internal(net.ParseIP(host)) {
				return fmt.Errorf("refusing to connect to the internal address %s", host)
			}
			return nil
		}
	}
	return d
}

// TLS returns the TLS settings for a target, or an error when the configured
// client certificate or CA cannot be used.
func TLS(t policy.Target) (*tls.Config, error) {
	conf := &tls.Config{}
	if t.ClientCert != "" {
		cert, err := tls.LoadX509KeyPair(t.ClientCert, t.ClientKey)
		if err != nil {
			return nil, fmt.Errorf("could not load the client certificate: %w", err)
		}
		conf.Certificates = []tls.Certificate{cert}
	}
	if t.ClientCA != "" {
		pem, err := os.ReadFile(t.ClientCA)
		if err != nil {
			return nil, fmt.Errorf("could not read client_ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("client_ca %s holds no PEM certificate", t.ClientCA)
		}
		conf.RootCAs = pool
	}
	return conf, nil
}

// Transport builds the transport for a policy.
func Transport(p *policy.Policy) (*http.Transport, error) {
	conf, err := TLS(p.Target)
	if err != nil {
		return nil, err
	}
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.TLSClientConfig = conf
	if p.Hosted.PublicOnly {
		t.Proxy = nil // a proxy would connect on our behalf and skip the check
		t.DialContext = Dialer(true).DialContext
	}
	return t, nil
}
