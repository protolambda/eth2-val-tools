//go:build linux && cgo

package cuda

/*
#cgo LDFLAGS: -ldl
#include <stdlib.h>
#include "cuda.h"
*/
import "C"

import (
	_ "embed"
	"errors"
	"runtime"
	"unsafe"
)

//go:embed kernel.ptx
var cudaKernel string

const Supported = true

func Open(subtreeHeight int) (*Backend, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	kernel := C.CString(cudaKernel)
	defer C.free(unsafe.Pointer(kernel))
	var name [256]C.char
	var errMsg [256]C.char
	if C.pqvrf_cuda_init(kernel, &name[0], C.int(len(name)), &errMsg[0], C.int(len(errMsg))) != 0 {
		return nil, errors.New(C.GoString(&errMsg[0]))
	}
	return &Backend{name: C.GoString(&name[0]), subtreeHeight: subtreeHeight}, nil
}

func (c *Backend) TopTree(lanes *[14]uint32, depth int) ([]uint32, error) {
	c.Lock()
	defer c.Unlock()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	pre := lanesToWords(lanes)
	nodes := make([]uint64, 4*(depth-c.subtreeHeight+2))
	var errMsg [256]C.char
	if C.pqvrf_cuda_run((*C.ulonglong)(unsafe.Pointer(&pre[0])), C.int(depth), C.int(c.subtreeHeight),
		(*C.ulonglong)(unsafe.Pointer(&nodes[0])), &errMsg[0], C.int(len(errMsg))) != 0 {
		return nil, errors.New(C.GoString(&errMsg[0]))
	}
	return wordsToLanes(nodes), nil
}
