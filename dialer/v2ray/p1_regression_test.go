package v2ray

import (
	"testing"

	"github.com/daeuniverse/outbound/protocol/vmess"
)

func TestAutoCipherMatchesVMessConstants(t *testing.T) {
	orig := hasAESGCMHardwareSupport
	t.Cleanup(func() { hasAESGCMHardwareSupport = orig })

	hasAESGCMHardwareSupport = true
	if got := getAutoCipher(); vmess.Cipher(got) != vmess.CipherAES128GCM {
		t.Fatalf("with AES-GCM hardware: got %q, want %q", got, vmess.CipherAES128GCM)
	}
	hasAESGCMHardwareSupport = false
	if got := getAutoCipher(); vmess.Cipher(got) != vmess.CipherC20P1305 {
		t.Fatalf("without AES-GCM hardware: got %q, want %q", got, vmess.CipherC20P1305)
	}
}
