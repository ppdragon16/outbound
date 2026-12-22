package proto

import "testing"

func TestAuthChainADecodeUninitializedReturnsErrorNotPanic(t *testing.T) {
	p := NewAuthChainA()
	if _, _, err := p.Decode([]byte{1, 2, 3, 4, 5, 6, 7, 8}); err == nil {
		t.Fatal("expected error from uninitialized authChainA.Decode, got nil")
	}
}
