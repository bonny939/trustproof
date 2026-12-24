package importer

import (
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// HAR drafts a policy from a captured HAR file (browser DevTools → Network →
// Export HAR, or a proxy). It discovers the API surface from real usage: it
// templatizes concrete object ids in each path to {id}, dedups by method and
// path, notes which requests carried a body and whether an Authorization bearer
// was seen, and lists the concrete ids it observed so they can seed records.
// Who may do what is still the owner's decision and is never guessed.
// HAR drafts a policy from a captured HAR file (browser or proxy export).
func HAR(src []byte) (string, error) { return harImport(src, false) }

// HARMobile is HAR for a mobile-app capture (mitmproxy, Charles, Burp exported
// as HAR). A phone's traffic is mostly third-party telemetry and crash
// reporting; in mobile mode those hosts are dropped so the draft is the app's
// own backend, which is where mobile authorization actually lives.
func HARMobile(src []byte) (string, error) { return harImport(src, true) }

// noisyHost reports whether a host is third-party telemetry rather than the
// app's own backend, so a mobile capture can be reduced to the API under test.
func noisyHost(host string) bool {
	host = strings.ToLower(host)
	for _, n := range []string{
		"google-analytics.com", "googletagmanager.com", "doubleclick.net", "googlesyndication.com",
		"crashlytics.com", "firebaseio.com", "firebaseinstallations", "firebaseremoteconfig",
		"app-measurement.com", "sentry.io", "bugsnag.com", "appsflyer.com", "adjust.com",
		"branch.io", "amplitude.com", "mixpanel.com", "segment.io", "segment.com",
		"facebook.com", "graph.facebook", "fbcdn.net", "onesignal.com", "flurry.com",
		"gstatic.com", "googleapis.com", "apple.com", "icloud.com", "cloudfront.net",
	} {
		if strings.Contains(host, n) {
			return true
		}
	}
	return false
}

func harImport(src []byte, mobile bool) (string, error) {
	var h struct {
		Log struct {
			Entries []struct {
				Request struct {
					Method  string `json:"method"`
					URL     string `json:"url"`
					Headers []struct {
						Name  string `json:"name"`
						Value string `json:"value"`
					} `json:"headers"`
					PostData struct {
						Text string `json:"text"`
					} `json:"postData"`
				} `json:"request"`
				Response struct {
					Status  int `json:"status"`
					Content struct {
						MimeType string `json:"mimeType"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(src, &h); err != nil {
		return "", fmt.Errorf("could not read this HAR file as JSON: %w", err)
	}
	if len(h.Log.Entries) == 0 {
		return "", fmt.Errorf("this HAR has no entries")
	}
	type seen struct {
		route
		host string
	}
	uniq := map[string]seen{}
	ids := map[string]map[string]bool{} // type -> observed ids
	bearer := false
	hosts := map[string]int{}
	for _, e := range h.Log.Entries {
		u, err := url.Parse(e.Request.URL)
		if err != nil {
			continue
		}
		if mobile && noisyHost(u.Host) {
			continue // third-party telemetry, not the app's backend
		}
		path := u.Path
		if !apiish(path, e.Response.Content.MimeType) {
			continue
		}
		for _, hd := range e.Request.Headers {
			if strings.EqualFold(hd.Name, "authorization") && strings.HasPrefix(hd.Value, "Bearer ") {
				bearer = true
			}
		}
		tmpl, observed := templatize(path)
		tp := typeOf(strings.TrimSuffix(tmpl, "/{id}"))
		if len(observed) > 0 && tp != "" {
			if ids[tp] == nil {
				ids[tp] = map[string]bool{}
			}
			for _, v := range observed {
				ids[tp][v] = true
			}
		}
		key := e.Request.Method + " " + tmpl
		if _, ok := uniq[key]; !ok {
			uniq[key] = seen{route{e.Request.Method, tmpl, "", e.Request.PostData.Text != ""}, u.Host}
			hosts[u.Host]++
		}
	}
	if len(uniq) == 0 {
		return "", fmt.Errorf("no API requests were found in this HAR (looked for /api paths and JSON responses)")
	}
	var routes []route
	for _, s := range uniq {
		routes = append(routes, s.route)
	}
	out, err := draft(routes)
	if err != nil {
		return "", err
	}
	// Set a sensible base_url guess from the most common host.
	base := ""
	bestN := 0
	for host, n := range hosts {
		if n > bestN {
			bestN, base = n, host
		}
	}
	if base != "" {
		out = strings.Replace(out, "  base_url: https://staging.example.com  # TODO",
			"  base_url: https://"+base+"  # TODO confirm (discovered from the HAR)", 1)
	}

	var b strings.Builder
	b.WriteString(out)
	b.WriteString("\n# ---- Discovered from the HAR ----\n")
	if bearer {
		b.WriteString("# An Authorization: Bearer token was observed. Put each test user's own\n")
		b.WriteString("# token under identities[].headers.Authorization (use two users per role).\n")
	}
	if len(ids) > 0 {
		b.WriteString("# Concrete object ids seen (use them as record fields, and set a canary\n")
		b.WriteString("# that is unique text actually stored inside each record):\n")
		var types []string
		for t := range ids {
			types = append(types, t)
		}
		sort.Strings(types)
		for _, t := range types {
			var vs []string
			for v := range ids[t] {
				vs = append(vs, v)
			}
			sort.Strings(vs)
			if len(vs) > 6 {
				vs = vs[:6]
			}
			fmt.Fprintf(&b, "#   %s: %s\n", t, strings.Join(vs, ", "))
		}
	}
	return b.String(), nil
}

// apiish keeps requests that look like API calls and drops static assets.
func apiish(path, mime string) bool {
	low := strings.ToLower(path)
	for _, ext := range []string{".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".ico", ".woff", ".woff2", ".ttf", ".map", ".webp", ".mp4"} {
		if strings.HasSuffix(low, ext) {
			return false
		}
	}
	if strings.Contains(low, "/api/") || strings.HasPrefix(low, "/api") {
		return true
	}
	return strings.Contains(strings.ToLower(mime), "json")
}

var reUUID = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
var reNum = regexp.MustCompile(`^\d+$`)
var reHexTok = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
var reHasDigit = regexp.MustCompile(`\d`)

// templatize replaces id-like path segments with {id} and returns the concrete
// values it collapsed, so they can seed records.
func templatize(path string) (string, []string) {
	segs := strings.Split(path, "/")
	var observed []string
	for i, s := range segs {
		if isID(s) {
			observed = append(observed, s)
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/"), observed
}

func isID(s string) bool {
	if s == "" {
		return false
	}
	if reUUID.MatchString(s) || reNum.MatchString(s) || reHexTok.MatchString(s) {
		return true
	}
	// long token containing digits (nanoid/ULID-style), but not a plain word
	if len(s) >= 12 && reHasDigit.MatchString(s) && !strings.Contains(s, ".") {
		return true
	}
	return false
}
