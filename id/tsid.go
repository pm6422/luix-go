package id

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// TSIDEpoch is 2020-01-01T00:00:00Z in epoch milliseconds (matches Java TsidGenerator).
	TSIDEpoch int64 = 1_577_836_800_000

	NodeBits    = 10
	CounterBits = 12
	MaxNodeID   = (1 << NodeBits) - 1

	timestampShift = NodeBits + CounterBits
	counterMask    = (int64(1) << CounterBits) - 1
)

var defaultGenerator = mustNewRandom()

func mustNewRandom() *Generator {
	n, err := rand.Int(rand.Reader, big.NewInt(MaxNodeID+1))
	if err != nil {
		return New(0)
	}
	g, err := NewChecked(int(n.Int64()))
	if err != nil {
		return New(0)
	}
	return g
}

// Generator is a thread-safe 64-bit numeric TSID generator bit-compatible with Java TsidGenerator.
type Generator struct {
	nodeID        int64
	mu            sync.Mutex
	lastTimestamp int64
	counter       int64
}

// New creates a generator pinned to nodeID (0..1023), panicking if out of range.
func New(nodeID int) *Generator {
	g, err := NewChecked(nodeID)
	if err != nil {
		panic(err)
	}
	return g
}

// NewChecked creates a generator pinned to nodeID (0..1023).
func NewChecked(nodeID int) (*Generator, error) {
	if nodeID < 0 || nodeID > MaxNodeID {
		return nil, fmt.Errorf("id: nodeID must be between 0 and %d, got %d", MaxNodeID, nodeID)
	}
	return &Generator{
		nodeID:        int64(nodeID),
		lastTimestamp: -1,
	}, nil
}

// NodeID returns this generator's 10-bit node identifier.
func (g *Generator) NodeID() int {
	return int(g.nodeID)
}

// Generate returns the next strictly monotonic 64-bit TSID.
func (g *Generator) Generate() int64 {
	g.mu.Lock()
	defer g.mu.Unlock()

	now := time.Now().UnixMilli()
	if now <= g.lastTimestamp {
		g.counter = (g.counter + 1) & counterMask
		if g.counter == 0 {
			g.lastTimestamp++
		}
		now = g.lastTimestamp
	} else {
		g.lastTimestamp = now
		g.counter = 0
	}
	return ((now - TSIDEpoch) << timestampShift) | (g.nodeID << CounterBits) | g.counter
}

// NextID generates the next 64-bit numeric TSID using the default generator.
func NextID() int64 {
	return defaultGenerator.Generate()
}

// NextIDString generates the next numeric TSID formatted as a base-10 string.
func NextIDString() string {
	return strconv.FormatInt(NextID(), 10)
}

// EnsureID returns current if non-blank; otherwise generates a new TSID string.
func EnsureID(current string) string {
	if strings.TrimSpace(current) != "" {
		return current
	}
	return NextIDString()
}

// ExtractTime extracts the embedded UTC timestamp from a 64-bit TSID value.
func ExtractTime(tsid int64) time.Time {
	millisSinceEpoch := uint64(tsid) >> timestampShift
	return time.UnixMilli(TSIDEpoch + int64(millisSinceEpoch)).UTC()
}
