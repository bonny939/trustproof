package report

import (
	"bufio"
	"bytes"
	"os"
	"strings"
)

// ReadWaivers loads a waiver file: one finding ID per line, with an optional
// reason after whitespace. Blank lines and lines starting with # are ignored.
// Example:
//
//	# accepted 2026-12, tracked in JIRA-1423, fix shipping next sprint
//	TP-1A2B3C4D   legacy export endpoint, compensating control in the gateway
//	RATE-01       rate limiting handled by Cloudflare in front of the app
//
// A waived finding still appears in the report, labelled with its reason, so an
// accepted risk stays auditable; it just no longer fails CI.
func ReadWaivers(path string) (map[string]string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		id := line
		reason := ""
		if i := strings.IndexAny(line, " \t"); i > 0 {
			id = line[:i]
			reason = strings.TrimSpace(line[i:])
		}
		out[id] = reason
	}
	return out, sc.Err()
}
