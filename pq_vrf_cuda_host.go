//go:build cgo

package main

/*
int pqvrf_cuda_host_run(const unsigned long long *pre, int depth, int subh, unsigned long long *out);
*/
import "C"

import (
	"errors"
	"unsafe"
)

func pqVRFLanesToWords(lanes *[14]uint32) (pre [7]uint64) {
	for i := range pre {
		pre[i] = pqDeinterleave(lanes[2*i], lanes[2*i+1])
	}
	return pre
}

func pqVRFWordsToLanes(nodes []uint64) []uint32 {
	out := make([]uint32, 2*len(nodes))
	for i, v := range nodes {
		out[2*i], out[2*i+1] = pqInterleave(v)
	}
	return out
}

type pqVRFCUDAHost struct {
	subtreeHeight int
}

func (h *pqVRFCUDAHost) SubtreeHeight() int {
	return h.subtreeHeight
}

func (h *pqVRFCUDAHost) Name() string {
	return "cuda kernel on the host"
}

func (h *pqVRFCUDAHost) TopTree(lanes *[14]uint32, depth int) ([]uint32, error) {
	pre := pqVRFLanesToWords(lanes)
	nodes := make([]uint64, 4*(depth-h.subtreeHeight+2))
	if C.pqvrf_cuda_host_run((*C.ulonglong)(unsafe.Pointer(&pre[0])), C.int(depth), C.int(h.subtreeHeight), (*C.ulonglong)(unsafe.Pointer(&nodes[0]))) != 0 {
		return nil, errors.New("out of memory")
	}
	return pqVRFWordsToLanes(nodes), nil
}
