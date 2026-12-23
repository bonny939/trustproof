package importer

import (
	"strings"
	"testing"
)

func TestHARDiscovery(t *testing.T) {
	har := `{"log":{"entries":[
	 {"request":{"method":"GET","url":"https://app.example.com/api/members/01a26920-f140-754b-b3c1-2c1c45b93920","headers":[{"name":"Authorization","value":"Bearer 153|abc"}],"postData":{"text":""}},"response":{"status":200,"content":{"mimeType":"application/json"}}},
	 {"request":{"method":"GET","url":"https://app.example.com/api/members/b06f1cc6-212b-40ee-b4fb-c457c8dd67a0/loans","headers":[],"postData":{"text":""}},"response":{"status":200,"content":{"mimeType":"application/json"}}},
	 {"request":{"method":"POST","url":"https://app.example.com/api/loans","headers":[],"postData":{"text":"{\"amount\":500}"}},"response":{"status":201,"content":{"mimeType":"application/json"}}},
	 {"request":{"method":"GET","url":"https://app.example.com/assets/app.js","headers":[],"postData":{"text":""}},"response":{"status":200,"content":{"mimeType":"application/javascript"}}}
	]}}`
	out, err := HAR([]byte(har))
	if err != nil {
		t.Fatal(err)
	}
	// static asset dropped, ids templatized, base guessed, bearer + ids surfaced
	for _, want := range []string{"/api/members/{id}", "/api/members/{id}/loans", "/api/loans",
		"app.example.com", "Authorization: Bearer token was observed", "01a26920-f140-754b-b3c1-2c1c45b93920"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in draft", want)
		}
	}
	if strings.Contains(out, "app.js") {
		t.Error("static asset should have been dropped")
	}
	if strings.Count(out, "/api/members/{id}\n") == 0 && !strings.Contains(out, "/api/members/{id}") {
		t.Error("expected templatized member path")
	}
}
