//go:build cgo

package cuda

/*
int pqvrf_cuda_host_run(const unsigned long long *pre, int depth, int subh, unsigned long long *out);
*/
import "C"

import (
	"errors"
	"unsafe"
)

type Host struct {
	subtreeHeight int
}

func NewHost(subtreeHeight int) *Host {
	return &Host{subtreeHeight: subtreeHeight}
}

func (h *Host) SubtreeHeight() int {
	return h.subtreeHeight
}

func (h *Host) Name() string {
	return "cuda kernel on the host"
}

func (h *Host) TopTree(lanes *[14]uint32, depth int) ([]uint32, error) {
	pre := lanesToWords(lanes)
	nodes := make([]uint64, 4*(depth-h.subtreeHeight+2))
	if C.pqvrf_cuda_host_run((*C.ulonglong)(unsafe.Pointer(&pre[0])), C.int(depth), C.int(h.subtreeHeight), (*C.ulonglong)(unsafe.Pointer(&nodes[0]))) != 0 {
		return nil, errors.New("out of memory")
	}
	return wordsToLanes(nodes), nil
}
