package main

import (
	"encoding/binary"
	"fmt"
)

var pqVRFGPUSubtreeHeight = 0

type pqVRFGPU interface {
	Name() string
	SubtreeHeight() int
	TopTree(lanes *[14]uint32, depth int) ([]uint32, error)
}

var pqVRFGPUBackends = map[string]func() (pqVRFGPU, error){}

var pqVRFGPUOrder = []string{"metal", "cuda"}

func openPQVRFGPU(choice string, log func(format string, args ...any)) (pqVRFGPU, error) {
	switch choice {
	case "off":
		return nil, nil
	case "auto":
		for _, name := range pqVRFGPUOrder {
			open, ok := pqVRFGPUBackends[name]
			if !ok {
				continue
			}
			gpu, err := open()
			if err != nil {
				log("no %s gpu: %v", name, err)
				continue
			}
			return gpu, nil
		}
		return nil, nil
	default:
		open, ok := pqVRFGPUBackends[choice]
		if !ok {
			return nil, fmt.Errorf("this build has no %q gpu support", choice)
		}
		return open()
	}
}

func pqInterleave(v uint64) (even, odd uint32) {
	for i := 0; i < 32; i++ {
		even |= uint32(v>>(2*i)&1) << i
		odd |= uint32(v>>(2*i+1)&1) << i
	}
	return even, odd
}

func pqDeinterleave(even, odd uint32) (v uint64) {
	for i := 0; i < 32; i++ {
		v |= uint64(even>>i&1) << (2 * i)
		v |= uint64(odd>>i&1) << (2*i + 1)
	}
	return v
}

func pqVRFGPULanes(seed [32]byte) (lanes [14]uint32) {
	var block [56]byte
	n := copy(block[:], pqVRFSecretDomain)
	n += copy(block[n:], seed[:])
	block[n+8] = 0x01
	for i := 0; i < 7; i++ {
		lanes[2*i], lanes[2*i+1] = pqInterleave(binary.LittleEndian.Uint64(block[8*i:]))
	}
	return lanes
}

func pqVRFGPUNode(words []uint32) (node [32]byte) {
	for lane := 0; lane < 4; lane++ {
		binary.LittleEndian.PutUint64(node[8*lane:], pqDeinterleave(words[2*lane], words[2*lane+1]))
	}
	return node
}

func pqVRFStateGPU(gpu pqVRFGPU, seed [32]byte, depth int) (root [32]byte, siblings [][32]byte, err error) {
	subtreeHeight := gpu.SubtreeHeight()
	top := depth - subtreeHeight
	lanes := pqVRFGPULanes(seed)
	words, err := gpu.TopTree(&lanes, depth)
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
