package web

import (
	"fmt"
	"net/url"
	"os"
	"strings"

	"github.com/bonny939/trustproof/internal/policy"
)

func allowPrivate() bool { return os.Getenv("TRUSTPROOF_ALLOW_PRIVATE") == "1" }

// lockDown limits a customer's policy before it runs on our server. Every
// address in it must be on the host they proved they own, it may not name files
// on our disk, and it may not read our environment, where the billing keys are.
// The address guard is applied again at connection time, after DNS.
func lockDown(p *policy.Policy, host string) error {
	base, err := hostOf(p.Target.BaseURL, allowPrivate())
	if err != nil || !strings.EqualFold(base, host) {
		return fmt.Errorf("the policy's base_url host must match this verified target (%s)", host)
	}
	same := func(name, raw string) error {
		if raw == "" {
			return nil
		}
		u, err := url.Parse(raw)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || !strings.EqualFold(u.Host, host) {
			return fmt.Errorf("%s must be on the verified host %s. To test other hosts, run the CLI", name, host)
		}
		return nil
	}
	if err := same("target.mcp_url", p.Target.MCPURL); err != nil {
		return err
	}
	if err := same("target.graphql_url", p.Target.GraphQLURL); err != nil {
		return err
	}
	for _, r := range p.Reachability {
		if err := same("the reachability check "+r.Name, r.URL); err != nil {
			return err
		}
	}
	for _, id := range p.Identities {
		if id.Auth != nil && id.Auth.OAuth2 != nil {
			if err := same("the token_url of "+id.Name, id.Auth.OAuth2.TokenURL); err != nil {
				return err
			}
		}
		if id.BrowserLogin != nil {
			return fmt.Errorf("browser_login is only available in the CLI")
		}
	}
	if p.Target.ClientCert != "" || p.Target.ClientKey != "" || p.Target.ClientCA != "" {
		return fmt.Errorf("client certificates are only available in the CLI")
	}
	p.Hosted = policy.Hosted{NoEnv: true, PublicOnly: !allowPrivate()}
	if p.Target.MaxRequests == 0 || p.Target.MaxRequests > hostedMaxRequests {
		p.Target.MaxRequests = hostedMaxRequests
	}
	return nil
}

// hostedMaxRequests keeps one scan from tying up the shared server.
const hostedMaxRequests = 5000
