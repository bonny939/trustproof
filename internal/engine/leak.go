package engine

import (
	"encoding/json"
	"fmt"
	"html"
	"regexp"
	"sort"
	"strings"

	"github.com/bonny939/trustproof/internal/door"
)

// contains looks for a marker in the raw reply and in its decoded text, so a
// marker written with JSON escapes (or JSON inside JSON) is still found.
func contains(r *door.Reply, marker string) bool {
	// Web pages may write the marker with entities, such as &amp;.
	if raw := string(r.Raw); strings.Contains(raw, marker) || strings.Contains(html.UnescapeString(raw), marker) {
		return true
	}
	found := false
	walk(r.JSON, "", func(_ string, v any) {
		if s, ok := v.(string); ok && strings.Contains(s, marker) {
			found = true
		}
	})
	return found
}

func walk(v any, path string, f func(string, any)) {
	switch t := v.(type) {
	case map[string]any:
		for k, x := range t {
			p := k
			if path != "" {
				p = path + "." + k
			}
			walk(x, p, f)
		}
	case []any:
		for i, x := range t {
			walk(x, fmt.Sprintf("%s[%d]", path, i), f)
		}
	default:
		f(path, v)
	}
}

func flat(v any) map[string]string {
	out := map[string]string{}
	walk(v, "", func(p string, x any) { out[p] = fmt.Sprint(x) })
	return out
}

func changed(before, after any, skip map[string]bool) []string {
	a, b := flat(before), flat(after)
	seen := map[string]bool{}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			seen[k] = true
		}
	}
	for k := range b {
		if _, ok := a[k]; !ok {
			seen[k] = true
		}
	}
	var out []string
	for k := range seen {
		if !skip[k] {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

// telling reports whether a value is distinctive enough that seeing it in
// someone else's reply means something. "approved" or 30 are not.
func telling(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, len(t) >= 8
	case json.Number:
		s := t.String()
		return s, len(strings.Trim(s, "-.0")) >= 4
	}
	return "", false
}

// shared lists fields of the real record whose distinctive values also show
// up in this reply. common holds values too widespread to prove anything.
func shared(real any, r *door.Reply, common map[string]bool) []string {
	got := map[string]bool{}
	walk(r.JSON, "", func(_ string, v any) {
		if s, ok := telling(v); ok {
			got[s] = true
		}
	})
	sent := r.URL + " " + r.Body
	var out []string
	walk(real, "", func(p string, v any) {
		s, ok := telling(v)
		if ok && got[s] && !common[s] && !strings.Contains(sent, s) {
			out = append(out, p)
		}
	})
	sort.Strings(out)
	return out
}

// visible returns which hidden fields can be read. In a list only the entry
// that holds the marker is searched; for a single record the whole answer is.
func visible(v any, marker string, hide []string, list bool) []string {
	if list {
		if e := entry(v, marker); e != nil {
			v = e
		}
	}
	seen := map[string]bool{}
	walk(v, "", func(p string, x any) {
		if blank(x) {
			return
		}
		for _, h := range hide {
			for _, part := range strings.Split(p, ".") {
				if name, _, _ := strings.Cut(part, "["); name == h {
					seen[h] = true
				}
			}
		}
	})
	var out []string
	for h := range seen {
		out = append(out, h)
	}
	sort.Strings(out)
	return out
}

// blank covers values that give nothing away: empty, null, or all stars.
func blank(v any) bool {
	if v == nil {
		return true
	}
	s, ok := v.(string)
	return ok && strings.Trim(s, "*•xX ") == ""
}

// entry finds the outermost list item that holds the marker.
func entry(v any, marker string) any {
	switch t := v.(type) {
	case []any:
		for _, x := range t {
			if has(x, marker) {
				return x
			}
		}
	case map[string]any:
		for _, x := range t {
			if e := entry(x, marker); e != nil {
				return e
			}
		}
	}
	return nil
}

func has(v any, marker string) bool {
	ok := false
	walk(v, "", func(_ string, x any) {
		if s, y := x.(string); y && strings.Contains(s, marker) {
			ok = true
		}
	})
	return ok
}

var digitGap = regexp.MustCompile(`([0-9])[, \x{00a0}]([0-9]{3})`)

// pageText undoes entities and thousands separators, so 31,750 matches 31750.
func pageText(s string) string {
	s = html.UnescapeString(s)
	for i := 0; i < 4; i++ {
		s = digitGap.ReplaceAllString(s, "$1$2")
	}
	return s
}
