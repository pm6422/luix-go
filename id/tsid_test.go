package id

import (
	"sync"
	"testing"
	"time"
)

func TestTsidMonotonicAndNodeID(t *testing.T) {
	g := New(42)
	if g.NodeID() != 42 {
		t.Fatalf("NodeID() = %d, want 42", g.NodeID())
	}

	before := time.Now().UTC().Add(-time.Second)
	var prev int64
	for i := 0; i < 10_000; i++ {
		cur := g.Generate()
		if cur <= prev {
			t.Fatalf("non-monotonic TSID at %d: %d <= %d", i, cur, prev)
		}
		node := (cur >> CounterBits) & MaxNodeID
		if node != 42 {
			t.Fatalf("node bits = %d, want 42", node)
		}
		prev = cur
	}
	after := time.Now().UTC().Add(time.Second)

	extracted := ExtractTime(prev)
	if extracted.Before(before) || extracted.After(after) {
		t.Fatalf("ExtractTime = %v not in [%v, %v]", extracted, before, after)
	}
}

func TestTsidConcurrencyUnique(t *testing.T) {
	const goroutines = 8
	const perG = 1000
	results := make(chan int64, goroutines*perG)

	var wg sync.WaitGroup
	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < perG; j++ {
				results <- NextID()
			}
		}()
	}
	wg.Wait()
	close(results)

	seen := make(map[int64]struct{}, goroutines*perG)
	for v := range results {
		if _, dup := seen[v]; dup {
			t.Fatalf("duplicate TSID generated: %d", v)
		}
		seen[v] = struct{}{}
	}
}

func TestEnsureID(t *testing.T) {
	if got := EnsureID("existing-id"); got != "existing-id" {
		t.Fatalf("got %q, want existing-id", got)
	}
	if got := EnsureID("  "); got == "" {
		t.Fatal("expected generated ID for blank input")
	}
}

func TestInvalidNodeID(t *testing.T) {
	if _, err := NewChecked(-1); err == nil {
		t.Fatal("expected error for negative nodeID")
	}
	if _, err := NewChecked(MaxNodeID + 1); err == nil {
		t.Fatal("expected error for nodeID > MaxNodeID")
	}
}
