// Package miniyaml reads the small, predictable part of YAML that policy
// files need: nested maps, lists, one-line flow lists and maps, quoted and
// plain scalars, and comments. Anything else (anchors, tags, multi-line
// strings, tabs) is refused with a line number instead of being guessed at,
// because a misread rule in a security policy is worse than an error.
package miniyaml

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

type line struct {
	num    int
	indent int
	text   string
}

type parser struct {
	lines []line
	pos   int
}

var intRe = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?$`)

// Parse returns map[string]any, []any, string, json.Number, bool or nil.
func Parse(src []byte) (any, error) {
	p := &parser{}
	text := strings.TrimPrefix(string(src), "\ufeff")
	for i, raw := range strings.Split(text, "\n") {
		raw = strings.TrimRight(raw, " \r\t")
		body := strings.TrimLeft(raw, " ")
		if strings.HasPrefix(body, "\t") {
			return nil, fmt.Errorf("line %d: use spaces, not tabs, to indent", i+1)
		}
		indent := len(raw) - len(body)
		body, err := stripComment(body)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", i+1, err)
		}
		if body == "" || (body == "---" && len(p.lines) == 0) {
			continue
		}
		p.lines = append(p.lines, line{i + 1, indent, body})
	}
	if len(p.lines) == 0 {
		return nil, fmt.Errorf("the file is empty")
	}
	v, err := p.block(p.lines[0].indent)
	if err != nil {
		return nil, err
	}
	if p.pos < len(p.lines) {
		return nil, fmt.Errorf("line %d: indentation does not line up with the lines above", p.lines[p.pos].num)
	}
	return v, nil
}

// stripComment removes a trailing comment that is outside quotes.
func stripComment(s string) (string, error) {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q == '"' && c == '\\':
			i++
		case q != 0:
			if c == q {
				q = 0
			}
		case (c == '"' || c == '\'') && (i == 0 || strings.IndexByte(" [{,:", s[i-1]) >= 0):
			q = c
		case c == '#' && (i == 0 || s[i-1] == ' '):
			return strings.TrimRight(s[:i], " "), nil
		}
	}
	if q != 0 {
		return "", fmt.Errorf("a quote is opened but never closed on this line")
	}
	return s, nil
}

func isItem(s string) bool { return s == "-" || strings.HasPrefix(s, "- ") }

func (p *parser) block(indent int) (any, error) {
	l := p.lines[p.pos]
	if isItem(l.text) {
		return p.list(indent)
	}
	if _, _, ok, err := splitKey(l.text); err != nil {
		return nil, fmt.Errorf("line %d: %w", l.num, err)
	} else if ok {
		return p.mapping(indent)
	}
	p.pos++
	return p.scalar(l.text, l.num)
}

func (p *parser) list(indent int) (any, error) {
	out := []any{}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent != indent || !isItem(l.text) {
			if l.indent > indent {
				return nil, fmt.Errorf("line %d: unexpected indentation", l.num)
			}
			break
		}
		rest := strings.TrimPrefix(l.text, "-")
		trimmed := strings.TrimLeft(rest, " ")
		if trimmed == "" {
			p.pos++
			if p.pos >= len(p.lines) || p.lines[p.pos].indent <= indent {
				return nil, fmt.Errorf("line %d: empty list item", l.num)
			}
			v, err := p.block(p.lines[p.pos].indent)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			continue
		}
		// Treat what follows the dash as a block that starts at its own column.
		p.lines[p.pos] = line{l.num, indent + 1 + len(rest) - len(trimmed), trimmed}
		v, err := p.block(p.lines[p.pos].indent)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

func (p *parser) mapping(indent int) (any, error) {
	out := map[string]any{}
	for p.pos < len(p.lines) {
		l := p.lines[p.pos]
		if l.indent < indent {
			break
		}
		if l.indent > indent {
			return nil, fmt.Errorf("line %d: unexpected indentation", l.num)
		}
		if isItem(l.text) {
			break
		}
		key, rest, ok, err := splitKey(l.text)
		if err != nil {
			return nil, fmt.Errorf("line %d: %w", l.num, err)
		}
		if !ok {
			return nil, fmt.Errorf("line %d: expected \"key: value\" but found %q", l.num, l.text)
		}
		if _, dup := out[key]; dup {
			return nil, fmt.Errorf("line %d: %q is set twice", l.num, key)
		}
		p.pos++
		if rest != "" {
			v, err := p.scalar(rest, l.num)
			if err != nil {
				return nil, err
			}
			out[key] = v
			continue
		}
		if p.pos < len(p.lines) {
			n := p.lines[p.pos]
			if n.indent > indent || (n.indent == indent && isItem(n.text)) {
				v, err := p.block(n.indent)
				if err != nil {
					return nil, err
				}
				out[key] = v
				continue
			}
		}
		out[key] = nil
	}
	return out, nil
}

// splitKey splits `key: rest`. ok is false when the text is a plain scalar.
func splitKey(s string) (key, rest string, ok bool, err error) {
	if s[0] == '"' || s[0] == '\'' {
		v, n, err := quoted(s)
		if err != nil {
			return "", "", false, err
		}
		if n < len(s) && s[n] == ':' && (n+1 == len(s) || s[n+1] == ' ') {
			return v, strings.TrimSpace(s[n+1:]), true, nil
		}
		return "", "", false, nil
	}
	if s[0] == '[' || s[0] == '{' {
		return "", "", false, nil
	}
	for i := 0; i < len(s); i++ {
		if s[i] == ':' && (i+1 == len(s) || s[i+1] == ' ') {
			return strings.TrimSpace(s[:i]), strings.TrimSpace(s[i+1:]), true, nil
		}
	}
	return "", "", false, nil
}

func quoted(s string) (string, int, error) {
	q := s[0]
	for i := 1; i < len(s); i++ {
		if q == '"' && s[i] == '\\' {
			i++
			continue
		}
		if s[i] != q {
			continue
		}
		if q == '\'' {
			if i+1 < len(s) && s[i+1] == '\'' {
				i++
				continue
			}
			return strings.ReplaceAll(s[1:i], "''", "'"), i + 1, nil
		}
		v, err := strconv.Unquote(s[:i+1])
		if err != nil {
			return "", 0, fmt.Errorf("cannot read the quoted text %s", s[:i+1])
		}
		return v, i + 1, nil
	}
	return "", 0, fmt.Errorf("a quote is opened but never closed")
}

func (p *parser) scalar(s string, num int) (any, error) {
	f := &flow{s: s}
	v, err := f.value(false)
	if err == nil {
		f.skip()
		if f.i != len(s) {
			err = fmt.Errorf("unexpected text after the value: %q", s[f.i:])
		}
	}
	if err != nil {
		return nil, fmt.Errorf("line %d: %w", num, err)
	}
	return v, nil
}

type flow struct {
	s string
	i int
}

func (f *flow) skip() {
	for f.i < len(f.s) && f.s[f.i] == ' ' {
		f.i++
	}
}

func (f *flow) value(inside bool) (any, error) {
	f.skip()
	if f.i >= len(f.s) {
		return nil, fmt.Errorf("a value is missing")
	}
	switch c := f.s[f.i]; c {
	case '"', '\'':
		v, n, err := quoted(f.s[f.i:])
		f.i += n
		return v, err
	case '[':
		f.i++
		out := []any{}
		for {
			f.skip()
			if f.i < len(f.s) && f.s[f.i] == ']' {
				f.i++
				return out, nil
			}
			v, err := f.value(true)
			if err != nil {
				return nil, err
			}
			out = append(out, v)
			if err := f.next(']'); err != nil {
				return nil, err
			}
		}
	case '{':
		f.i++
		out := map[string]any{}
		for {
			f.skip()
			if f.i < len(f.s) && f.s[f.i] == '}' {
				f.i++
				return out, nil
			}
			var key string
			if f.i < len(f.s) && (f.s[f.i] == '"' || f.s[f.i] == '\'') {
				k, n, err := quoted(f.s[f.i:])
				if err != nil {
					return nil, err
				}
				key = k
				f.i += n
			} else {
				n := strings.IndexAny(f.s[f.i:], ":,}")
				if n < 0 {
					return nil, fmt.Errorf("a { is opened but never closed on this line")
				}
				key = strings.TrimSpace(f.s[f.i : f.i+n])
				f.i += n
			}
			f.skip()
			if f.i >= len(f.s) || f.s[f.i] != ':' {
				return nil, fmt.Errorf("expected \"key: value\" inside { }")
			}
			f.i++
			if _, dup := out[key]; dup {
				return nil, fmt.Errorf("%q is set twice", key)
			}
			v, err := f.value(true)
			if err != nil {
				return nil, err
			}
			out[key] = v
			if err := f.next('}'); err != nil {
				return nil, err
			}
		}
	case '&', '*', '!', '|', '>', '%', '@', '`':
		return nil, fmt.Errorf("%q is a YAML feature policy files do not support; put the text in quotes", string(c))
	}
	end := len(f.s)
	if inside {
		if n := strings.IndexAny(f.s[f.i:], ",]}"); n >= 0 {
			end = f.i + n
		}
	}
	t := strings.TrimSpace(f.s[f.i:end])
	f.i = end
	if t == "" {
		return nil, fmt.Errorf("a value is missing")
	}
	if strings.Contains(t, ": ") || strings.HasSuffix(t, ":") {
		return nil, fmt.Errorf("put %q in quotes, it contains a colon", t)
	}
	switch t {
	case "true":
		return true, nil
	case "false":
		return false, nil
	case "null", "~":
		return nil, nil
	}
	if intRe.MatchString(t) {
		return json.Number(t), nil
	}
	return t, nil
}

func (f *flow) next(end byte) error {
	f.skip()
	if f.i >= len(f.s) {
		return fmt.Errorf("a %q is missing at the end of this line", string(end))
	}
	if f.s[f.i] == ',' {
		f.i++
		return nil
	}
	if f.s[f.i] == end {
		return nil
	}
	return fmt.Errorf("expected a comma or %q", string(end))
}
