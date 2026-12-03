//go:build !(linux && cgo)

package cuda

import "errors"

const Supported = false

var errUnsupported = errors.New("cuda needs a Linux build with cgo")

func Open(subtreeHeight int) (*Backend, error) {
	return nil, errUnsupported
}

func (c *Backend) TopTree(lanes *[14]uint32, depth int) ([]uint32, error) {
	return nil, errUnsupported
}
