package importer

import (
	"strings"
	"testing"
)

// A mobile capture is mostly third-party telemetry plus a few calls to the
// app's own backend. Mobile mode must keep the backend and drop the noise.
func TestHARMobileDropsTelemetry(t *testing.T) {
	har := `{"log":{"entries":[
    {"request":{"method":"GET","url":"https://api.myapp.com/api/users/42","headers":[],"postData":{"text":""}},"response":{"status":200,"content":{"mimeType":"application/json"}}},
    {"request":{"method":"GET","url":"https://api.myapp.com/api/orders/7","headers":[],"postData":{"text":""}},"response":{"status":200,"content":{"mimeType":"application/json"}}},
    {"request":{"method":"POST","url":"https://app-measurement.com/a","headers":[],"postData":{"text":"x"}},"response":{"status":200,"content":{"mimeType":"application/json"}}},
    {"request":{"method":"POST","url":"https://e.crashlytics.com/spi/v2/events","headers":[],"postData":{"text":"x"}},"response":{"status":200,"content":{"mimeType":"application/json"}}}
  ]}}`

	out, err := HARMobile([]byte(har))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "api.myapp.com") {
		t.Errorf("mobile draft dropped the app backend host")
	}
	for _, noise := range []string{"app-measurement.com", "crashlytics.com"} {
		if strings.Contains(out, noise) {
			t.Errorf("mobile draft kept telemetry host %q", noise)
		}
	}
}
