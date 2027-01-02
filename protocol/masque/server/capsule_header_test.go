package server

import "testing"

func TestCapsuleProtocolEnabledParsing(t *testing.T) {
	cases := []struct {
		name string
		vals []string
		want bool
	}{
		{"empty", nil, false},
		{"blank", []string{""}, false},
		{"true", []string{"?1"}, true},
		{"true with whitespace", []string{"  ?1  "}, true},
		{"true with params", []string{"?1; foo=bar"}, true},
		{"false with tricky param", []string{"?0; foo=?1"}, false},
		{"false", []string{"?0"}, false},
		{"multiple values second true", []string{"?0", "?1; a=1"}, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := capsuleProtocolEnabled(tc.vals); got != tc.want {
				t.Fatalf("capsuleProtocolEnabled(%q) = %v, want %v", tc.vals, got, tc.want)
			}
		})
	}
}
