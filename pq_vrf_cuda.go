//go:build linux && cgo

package main

/*
#cgo LDFLAGS: -ldl
#include <stdlib.h>
#include "pq_vrf_cuda.h"
*/
import "C"

import (
	_ "embed"
	"errors"
	"runtime"
	"sync"
	"unsafe"
)

//go:embed pq_vrf_cuda_kernel.ptx
var pqVRFCUDAKernel string

type pqVRFCUDA struct {
	sync.Mutex
	name          string
	subtreeHeight int
}

func init() {
	pqVRFGPUBackends["cuda"] = func() (pqVRFGPU, error) {
		if pqVRFGPUSubtreeHeight > 0 {
			return openPQVRFCUDA(pqVRFGPUSubtreeHeight)
		}
		return openPQVRFCUDA(6)
	}
}

func openPQVRFCUDA(subtreeHeight int) (*pqVRFCUDA, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	kernel := C.CString(pqVRFCUDAKernel)
	defer C.free(unsafe.Pointer(kernel))
	var name [256]C.char
	var errMsg [256]C.char
	if C.pqvrf_cuda_init(kernel, &name[0], C.int(len(name)), &errMsg[0], C.int(len(errMsg))) != 0 {
		return nil, errors.New(C.GoString(&errMsg[0]))
	}
	return &pqVRFCUDA{name: C.GoString(&name[0]), subtreeHeight: subtreeHeight}, nil
}

func (c *pqVRFCUDA) SubtreeHeight() int {
	return c.subtreeHeight
}

func (c *pqVRFCUDA) Name() string {
	return "cuda: " + c.name
}

func (c *pqVRFCUDA) TopTree(lanes *[14]uint32, depth int) ([]uint32, error) {
	c.Lock()
	defer c.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pre := pqVRFLanesToWords(lanes)
	nodes := make([]uint64, 4*(depth-c.subtreeHeight+2))
	var errMsg [256]C.char
	if C.pqvrf_cuda_run((*C.ulonglong)(unsafe.Pointer(&pre[0])), C.int(depth), C.int(c.subtreeHeight),
		(*C.ulonglong)(unsafe.Pointer(&nodes[0])), &errMsg[0], C.int(len(errMsg))) != 0 {
		return nil, errors.New(C.GoString(&errMsg[0]))
	}
	return pqVRFWordsToLanes(nodes), nil
}
