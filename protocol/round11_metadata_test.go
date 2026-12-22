package protocol

import (
	"strings"
	"testing"
)

func TestParseMetadataDomainLengthBounds(t *testing.T) {
	if _, err := ParseMetadata(":443"); err == nil {
		t.Fatal("expected error for empty domain")
	}
	if _, err := ParseMetadata(strings.Repeat("a", 256) + ":443"); err == nil {
		t.Fatal("expected error for 256-byte domain")
	}
	m, err := ParseMetadata(strings.Repeat("a", 255) + ":443")
	if err != nil {
		t.Fatalf("255-byte domain rejected: %v", err)
	}
	if m.Type != MetadataTypeDomain || len(m.Hostname) != 255 || m.Port != 443 {
		t.Fatalf("unexpected metadata: %+v", m)
	}
}
