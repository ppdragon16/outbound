package shadowsocks

import "testing"

func TestParseSip003WithoutOptsDoesNotPanic(t *testing.T) {
	got := ParseSip003("obfs-local")
	if got.Name != "simple-obfs" {
		t.Fatalf("ParseSip003 name = %q, want simple-obfs", got.Name)
	}
}
