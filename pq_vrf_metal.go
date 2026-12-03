//go:build darwin && cgo

package main

/*
#cgo CFLAGS: -fobjc-arc
#cgo LDFLAGS: -framework Metal -framework Foundation
#include <stdlib.h>
#include "pq_vrf_metal.h"
*/
import "C"

import (
	_ "embed"
	"errors"
	"strconv"
	"strings"
	"sync"
	"unsafe"
)

//go:embed pq_vrf.metal
var pqVRFMetalSource string

type pqVRFMetal struct {
	sync.Mutex
	name          string
	subtreeHeight int
}

func init() {
	pqVRFGPUBackends["metal"] = func() (pqVRFGPU, error) {
		if pqVRFGPUSubtreeHeight > 0 {
			return openPQVRFMetal(pqVRFGPUSubtreeHeight)
		}
		return openPQVRFMetal(10)
	}
}

func openPQVRFMetal(subtreeHeight int) (*pqVRFMetal, error) {
	source := C.CString(strings.ReplaceAll(pqVRFMetalSource, "SUBH", strconv.Itoa(subtreeHeight)))
	defer C.free(unsafe.Pointer(source))
	var name, errMsg [256]C.char
	if C.pqvrf_metal_init(source, &name[0], C.int(len(name)), &errMsg[0], C.int(len(errMsg))) != 0 {
		return nil, errors.New(C.GoString(&errMsg[0]))
	}
	return &pqVRFMetal{name: C.GoString(&name[0]), subtreeHeight: subtreeHeight}, nil
}

func (m *pqVRFMetal) SubtreeHeight() int {
	return m.subtreeHeight
}

func (m *pqVRFMetal) Name() string {
	return "metal: " + m.name
}

func (m *pqVRFMetal) TopTree(lanes *[14]uint32, depth int) ([]uint32, error) {
	m.Lock()
	defer m.Unlock()
	out := make([]uint32, 8*(depth-m.subtreeHeight+2))
	var errMsg [256]C.char
	if C.pqvrf_metal_run((*C.uint32_t)(unsafe.Pointer(&lanes[0])), C.int(depth), C.int(m.subtreeHeight),
		(*C.uint32_t)(unsafe.Pointer(&out[0])), &errMsg[0], C.int(len(errMsg))) != 0 {
		return nil, errors.New(C.GoString(&errMsg[0]))
	}
	return out, nil
}
