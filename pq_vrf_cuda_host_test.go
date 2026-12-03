//go:build cgo

package main

import "testing"

func TestPQVRFCUDAKernelOnHost(t *testing.T) {
	const subtreeHeight = 4
	gpu := &pqVRFCUDAHost{subtreeHeight: subtreeHeight}
	seed := [32]byte(mustHex(t, "daf88216f203768b2b7f5ad1f660622ceed2a74e2d39c80adba2319fb494b341"))
	for _, depth := range []int{5, 9, 14} {
		root, siblings, err := pqVRFStateGPU(gpu, seed, depth)
		if err != nil {
			t.Fatal(err)
		}
		wantRoot, wantSiblings := pqVRFState(seed, depth)
		if root != wantRoot {
			t.Fatalf("depth %d: kernel root %x, cpu root %x", depth, root, wantRoot)
		}
		for i := range wantSiblings {
			if siblings[i] != wantSiblings[i] {
				t.Fatalf("depth %d: sibling %d differs", depth, i)
			}
		}
	}
}
