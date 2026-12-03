package main

import (
	"encoding/binary"
	"fmt"

	"github.com/protolambda/eth2-val-tools/gpu"
	"github.com/protolambda/eth2-val-tools/gpu/lanes"
)

var pqVRFGPUSubtreeHeight = 0

func pqVRFGPULanes(seed [32]byte) (out [14]uint32) {
	var block [56]byte
	n := copy(block[:], pqVRFSecretDomain)
	n += copy(block[n:], seed[:])
	block[n+8] = 0x01
	for i := 0; i < 7; i++ {
		out[2*i], out[2*i+1] = lanes.Interleave(binary.LittleEndian.Uint64(block[8*i:]))
	}
	return out
}

func pqVRFGPUNode(words []uint32) (node [32]byte) {
	for lane := 0; lane < 4; lane++ {
		binary.LittleEndian.PutUint64(node[8*lane:], lanes.Deinterleave(words[2*lane], words[2*lane+1]))
	}
	return node
}

func pqVRFStateGPU(backend gpu.Backend, seed [32]byte, depth int) (root [32]byte, siblings [][32]byte, err error) {
	subtreeHeight := backend.SubtreeHeight()
	top := depth - subtreeHeight
	input := pqVRFGPULanes(seed)
	words, err := backend.TopTree(&input, depth)
	if err != nil {
		return root, nil, err
	}
	if len(words) != 8*(top+2) {
		return root, nil, fmt.Errorf("gpu returned %d words, want %d", len(words), 8*(top+2))
	}
	subtreeRoot, siblings := pqVRFState(seed, subtreeHeight)
	if gpuRoot := pqVRFGPUNode(words); gpuRoot != subtreeRoot {
		return root, nil, fmt.Errorf("gpu hashed the first subtree to %x, cpu to %x", gpuRoot, subtreeRoot)
	}
	root = subtreeRoot
	for k := 0; k < top; k++ {
		sibling := pqVRFGPUNode(words[8*(k+1):])
		siblings = append(siblings, sibling)
		root = pqVRFHashPair(root, sibling)
	}
	if gpuRoot := pqVRFGPUNode(words[8*(top+1):]); gpuRoot != root {
		return root, nil, fmt.Errorf("gpu hashed the tree to %x, its siblings give %x", gpuRoot, root)
	}
	return root, siblings, nil
}
