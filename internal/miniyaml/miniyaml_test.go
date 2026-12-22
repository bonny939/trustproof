package miniyaml

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	src := `
a: 1            # comment
b: "x # y: z"
c: 'it''s'
url: http://h:80/p#frag
n: 007
list:
  - one
  - { k: v, "q r": [1, "two", {d: true}], }
  - name: x
    deep:
      - y: null
same:
- p
- q: 2
  r: ~
empty: {}
path: "/a/{id}?q=1"
`
	v, err := Parse([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := json.Marshal(v)
	want := `{"a":1,"b":"x # y: z","c":"it's","empty":{},"list":["one",{"k":"v","q r":[1,"two",{"d":true}]},{"deep":[{"y":null}],"name":"x"}],"n":"007","path":"/a/{id}?q=1","same":["p",{"q":2,"r":null}],"url":"http://h:80/p#frag"}`
	if string(got) != want {
		t.Fatalf("got  %s\nwant %s", got, want)
	}
}

func TestRefuses(t *testing.T) {
	for _, src := range []string{"", "a: &x 1", "a: *x", "a: |\n  text", "a: !!int 1", "a: 1\na: 2", "a: [1, 2", "a: \"x", "\ta: 1",
		"a: b: c", "a:\n    b: 1\n  c: 2", "- a\nb: 1", "a: 1\n  b: 2", "a: {b 1}", "a: [1] x", "a: {b: 1, b: 2}", "- ", "a: \"\\q\""} {
		if v, err := Parse([]byte(src)); err == nil {
			t.Errorf("%q should be refused, got %v", src, v)
		} else if src != "" && !strings.Contains(err.Error(), "line ") {
			t.Errorf("%q: the error has no line number: %v", src, err)
		}
	}
}

func FuzzParse(f *testing.F) {
	f.Add([]byte("a:\n  - b: [1, {c: 'd'}]\n"))
	f.Fuzz(func(t *testing.T, b []byte) { Parse(b) })
}
