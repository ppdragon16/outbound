package masque

import (
	"testing"
	"time"
)

func TestMasqueURLRotationAndCapsuleFallback(t *testing.T) {
	cases := []struct {
		name        string
		link        string
		wantRot     time.Duration
		wantCapsule bool
	}{
		{
			name:        "defaults",
			link:        "masque://example.com:443#m",
			wantRot:     0,
			wantCapsule: false,
		},
		{
			name:        "short params",
			link:        "masque://example.com:443?rotation=30s&capsule=1#m",
			wantRot:     30 * time.Second,
			wantCapsule: true,
		},
		{
			name:        "long aliases",
			link:        "masque://example.com:443?connection_rotation_interval=2m&capsule_fallback=true#m",
			wantRot:     2 * time.Minute,
			wantCapsule: true,
		},
		{
			name:        "invalid rotation ignored",
			link:        "masque://example.com:443?rotation=notaduration&capsule=no#m",
			wantRot:     0,
			wantCapsule: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d, _, err := NewMasque(tc.link)
			if err != nil {
				t.Fatalf("NewMasque(%q): %v", tc.link, err)
			}
			m := d.(*Masque)
			if m.Rotation != tc.wantRot {
				t.Fatalf("Rotation = %v, want %v", m.Rotation, tc.wantRot)
			}
			if m.CapsuleFallback != tc.wantCapsule {
				t.Fatalf("CapsuleFallback = %v, want %v", m.CapsuleFallback, tc.wantCapsule)
			}
			rt, err := m.Dialer(nil, nil)
			if err != nil {
				t.Fatalf("Dialer: %v", err)
			}
			md := rt.(*Dialer)
			if md.rotationInterval != tc.wantRot {
				t.Fatalf("Dialer.rotationInterval = %v, want %v", md.rotationInterval, tc.wantRot)
			}
			if md.capsuleFallback != tc.wantCapsule {
				t.Fatalf("Dialer.capsuleFallback = %v, want %v", md.capsuleFallback, tc.wantCapsule)
			}
		})
	}
}
