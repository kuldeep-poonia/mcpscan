package stdioscanner

import (
	"strings"
	"testing"
)

func TestMaskString_URLCredentials(t *testing.T) {
	raw := "postgres://dbadmin:SuperSecretPass123@127.0.0.1:5432/prod"
	masked := MaskString(raw)
	if strings.Contains(masked, "SuperSecretPass123") {
		t.Fatalf("expected URL password to be masked, got %q", masked)
	}
	if !strings.HasPrefix(masked, "postgres://dbadmin:Sup...123@127.0.0.1:5432/prod") {
		t.Fatalf("unexpected masked URL format: %q", masked)
	}

	flagRaw := "--db-url=https://user:TopSecretToken99@localhost/api"
	flagMasked := MaskString(flagRaw)
	if strings.Contains(flagMasked, "TopSecretToken99") {
		t.Fatalf("expected flag URL password to be masked, got %q", flagMasked)
	}
}

func TestMaskValue_UTF8RuneSafe(t *testing.T) {
	val := "αβγδεζηθικλμ"
	masked := MaskValue(val)
	if masked != "αβγ...κλμ" {
		t.Fatalf("expected rune-safe masking, got %q", masked)
	}
}
