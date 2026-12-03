//go:build !(darwin && cgo)

package metal

import "errors"

const Supported = false

var errUnsupported = errors.New("metal needs a macOS build with cgo")

func Open(subtreeHeight int) (*Backend, error) {
	return nil, errUnsupported
}

func (m *Backend) TopTree(lanes *[14]uint32, depth int) ([]uint32, error) {
	return nil, errUnsupported
}
