package door

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"

	"trustproof/internal/policy"
)

// Reserved header keys that carry an identity's HMAC scheme from buildAuth to
// send(), which computes the signature per request and strips these before the
// request goes out.
const (
	hmacSecret   = "X-Tp-Hmac-Secret"
	hmacHeader   = "X-Tp-Hmac-Header"
	hmacAlgo     = "X-Tp-Hmac-Algo"
	hmacTemplate = "X-Tp-Hmac-Template"
	hmacPrefix   = "X-Tp-Hmac-Prefix"
	hmacTSHeader = "X-Tp-Hmac-Ts-Header"
)

func orElse(v, def string) string {
	if v == "" {
		return def
	}
	return v
}

// oauthToken fetches a bearer token for an identity using the client-credentials
// or password grant, the two flows automatable without a browser.
func (c *Client) oauthToken(ctx context.Context, id policy.Identity) (string, error) {
	o := id.Auth.OAuth2
	grant := orElse(o.Grant, "client_credentials")
	form := url.Values{"grant_type": {grant}}
	exp := func(s string) (string, error) { return policy.ExpandEnv(s) }
	for k, v := range map[string]string{"client_id": o.ClientID, "client_secret": o.ClientSecret, "scope": o.Scope} {
		if v == "" {
			continue
		}
		x, err := exp(v)
		if err != nil {
			return "", fmt.Errorf("identity %q: %w", id.Name, err)
		}
		form.Set(k, x)
		c.secret(x)
	}
	if grant == "password" {
		u, err1 := exp(o.Username)
		pw, err2 := exp(o.Password)
		if err1 != nil || err2 != nil {
			return "", fmt.Errorf("identity %q: bad oauth2 username/password", id.Name)
		}
		form.Set("username", u)
		form.Set("password", pw)
		c.secret(pw)
	}
	h := map[string]string{"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
	rep, err := c.send(ctx, "POST", o.TokenURL, form.Encode(), h)
	if err != nil {
		return "", fmt.Errorf("identity %q could not get an OAuth2 token: %w", id.Name, err)
	}
	if rep.Status/100 != 2 {
		return "", fmt.Errorf("identity %q: the token endpoint answered %d", id.Name, rep.Status)
	}
	tok, _ := dig(rep.JSON, orElse(o.TokenField, "access_token")).(string)
	if tok == "" {
		return "", fmt.Errorf("identity %q signed in but no token was in the answer", id.Name)
	}
	return tok, nil
}

// signHMAC computes and applies an HMAC signature over the request, when the
// identity's header map carries the reserved HMAC keys. It mutates headers in
// place: the signature (and optional timestamp) are set, and the reserved keys
// removed so they never leave the process.
func signHMAC(headers map[string]string, method, addr string, body []byte) {
	secret := headers[hmacSecret]
	if secret == "" {
		return
	}
	h := headers[hmacHeader]
	algo := headers[hmacAlgo]
	tmpl := headers[hmacTemplate]
	prefix := headers[hmacPrefix]
	tsHeader := headers[hmacTSHeader]
	for _, k := range []string{hmacSecret, hmacHeader, hmacAlgo, hmacTemplate, hmacPrefix, hmacTSHeader} {
		delete(headers, k)
	}
	path := addr
	if u, err := url.Parse(addr); err == nil {
		path = u.RequestURI()
	}
	ts := strconv.FormatInt(time.Now().Unix(), 10)
	signing := strings.NewReplacer(
		"{method}", strings.ToUpper(method),
		"{path}", path,
		"{body}", string(body),
		"{ts}", ts,
	).Replace(tmpl)
	var mk func() hash.Hash
	if algo == "sha512" {
		mk = sha512.New
	} else {
		mk = sha256.New
	}
	mac := hmac.New(mk, []byte(secret))
	mac.Write([]byte(signing))
	headers[h] = prefix + hex.EncodeToString(mac.Sum(nil))
	if tsHeader != "" {
		headers[tsHeader] = ts
	}
}
