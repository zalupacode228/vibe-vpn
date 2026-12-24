package pinger

import (
	"fmt"
	"testing"
	"vibe-go/pkg/models"
)

// Nodes that answer ICMP are stored by the main loop while fallback goroutines store the others.
// Without a lock on both sides Go aborts the whole program with "concurrent map writes".
func TestPingAllMixedNodesDoesNotCrash(t *testing.T) {
	var nodes []models.Node
	for i := 0; i < 400; i++ {
		n := models.Node{ID: fmt.Sprintf("n%d", i), Server: "127.0.0.1", Port: 443, Protocol: "hysteria2"}
		if i%2 == 0 {
			n.Server = "" // no ICMP answer, the fallback returns at once
		}
		nodes = append(nodes, n)
	}
	for i := 0; i < 20; i++ {
		if got := PingAllWithMode(nodes, true); len(got) != len(nodes) {
			t.Fatalf("got %d results, want %d", len(got), len(nodes))
		}
	}
}
