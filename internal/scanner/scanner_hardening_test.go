package scanner

import (
	"context"
	"testing"

	"github.com/kuldeep-poonia/mcpscan/pkg/types"
)

func TestResolveTargets_MaxUint32BroadcastNoOverflow(t *testing.T) {
	sc := NewScanner(types.ScanConfig{
		Target:      "255.255.255.255/32",
		AllowPublic: true,
	})
	ips, err := sc.ResolveTargets(context.Background())
	if err != nil {
		t.Fatalf("unexpected error for /32 max IPv4: %v", err)
	}
	if len(ips) != 1 || ips[0] != "255.255.255.255" {
		t.Fatalf("expected [255.255.255.255], got %v", ips)
	}
}
