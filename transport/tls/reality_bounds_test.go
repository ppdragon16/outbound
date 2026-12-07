package tls

import (
	"net/url"
	"strings"
	"testing"
)

// TestNewRealityRejectsOversizedSID pins the bounds checks: an sid longer than
// the short-id buffer used to panic encoding/hex (it writes into a fixed-size
// dst), and a pbk of the wrong length must be rejected before ecdh sees it.
func TestNewRealityRejectsOversizedSID(t *testing.T) {
	makeURL := func(sid, pbk string) string {
		q := url.Values{}
		q.Set("sni", "example.com")
		q.Set("sid", sid)
		q.Set("pbk", pbk)
		return "reality://user:pass@example.com:443?" + q.Encode()
	}
	validPBK := "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" // 32 zero bytes, raw-url base64

	for _, tt := range []struct {
		name    string
		sid     string
		pbk     string
		wantErr string
	}{
		{name: "sid too long", sid: strings.Repeat("ab", 32), pbk: validPBK, wantErr: "invalid reality sid"},
		{name: "sid odd length", sid: "abc", pbk: validPBK, wantErr: "invalid reality sid"},
		{name: "sid non hex", sid: "zz", pbk: validPBK, wantErr: "invalid reality sid"},
		{name: "pbk too short", sid: "abcd", pbk: "AAAA", wantErr: "invalid reality pbk"},
		{name: "pbk not base64", sid: "abcd", pbk: "!!!!", wantErr: "invalid reality pbk"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewReality(makeURL(tt.sid, tt.pbk), nil)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("NewReality = %v, want %q", err, tt.wantErr)
			}
		})
	}
}
