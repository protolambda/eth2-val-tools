package cuda

import (
	"sync"

	"github.com/protolambda/eth2-val-tools/gpu/lanes"
)

const DefaultSubtreeHeight = 6

type Backend struct {
	sync.Mutex
	name          string
	subtreeHeight int
}

func (c *Backend) Name() string {
	return "cuda: " + c.name
}

func (c *Backend) SubtreeHeight() int {
	return c.subtreeHeight
}

func lanesToWords(in *[14]uint32) (pre [7]uint64) {
	for i := range pre {
		pre[i] = lanes.Deinterleave(in[2*i], in[2*i+1])
	}
	return pre
}

func wordsToLanes(nodes []uint64) []uint32 {
	out := make([]uint32, 2*len(nodes))
	for i, v := range nodes {
		out[2*i], out[2*i+1] = lanes.Interleave(v)
	}
	return out
}
