package netx

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/bonny939/trustproof/internal/policy"
)

func write(t *testing.T, name, kind string, der []byte) string {
	t.Helper()
	f := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

func TestMutualTLS(t *testing.T) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tester"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, IsCA: true, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(cert)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(r.TLS.PeerCertificates[0].Subject.CommonName))
	}))
	srv.TLS = &tls.Config{ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: pool}
	srv.StartTLS()
	defer srv.Close()
	kb, _ := x509.MarshalECPrivateKey(key)
	target := policy.Target{ClientCA: write(t, "ca.pem", "CERTIFICATE", srv.Certificate().Raw)}
	get := func(tg policy.Target) error {
		tr, err := Transport(&policy.Policy{Target: tg})
		if err != nil {
			return err
		}
		res, err := (&http.Client{Transport: tr}).Get(srv.URL)
		if err == nil {
			res.Body.Close()
		}
		return err
	}
	if get(target) == nil {
		t.Error("the server accepted a client without a certificate; the test proves nothing")
	}
	target.ClientCert, target.ClientKey = write(t, "c.pem", "CERTIFICATE", der), write(t, "k.pem", "EC PRIVATE KEY", kb)
	if err := get(target); err != nil {
		t.Errorf("mutual TLS failed: %v", err)
	}
	target.ClientKey = "/nowhere.pem"
	if get(target) == nil {
		t.Error("a missing key file was ignored")
	}
}

func TestInternalAddresses(t *testing.T) {
	for ip, want := range map[string]bool{"127.0.0.1": true, "10.1.2.3": true, "192.168.1.1": true, "169.254.169.254": true,
		"100.64.0.1": true, "0.0.0.0": true, "::1": true, "fd00::1": true, "::ffff:10.0.0.1": true, "8.8.8.8": false, "2606:4700::1111": false} {
		if Internal(net.ParseIP(ip)) != want {
			t.Errorf("%s: want internal=%v", ip, want)
		}
	}
}
