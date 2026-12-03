package gpu

import (
	"fmt"

	"github.com/protolambda/eth2-val-tools/gpu/cuda"
	"github.com/protolambda/eth2-val-tools/gpu/metal"
)

type Backend interface {
	Name() string
	SubtreeHeight() int
	TopTree(lanes *[14]uint32, depth int) ([]uint32, error)
}

type kind struct {
	name      string
	supported bool
	open      func(subtreeHeight int) (Backend, error)
}

var kinds = []kind{
	{"metal", metal.Supported, func(subtreeHeight int) (Backend, error) {
		if subtreeHeight == 0 {
			subtreeHeight = metal.DefaultSubtreeHeight
		}
		return metal.Open(subtreeHeight)
	}},
	{"cuda", cuda.Supported, func(subtreeHeight int) (Backend, error) {
		if subtreeHeight == 0 {
			subtreeHeight = cuda.DefaultSubtreeHeight
		}
		return cuda.Open(subtreeHeight)
	}},
}

func Open(choice string, subtreeHeight int, log func(format string, args ...any)) (Backend, error) {
	if choice == "off" {
		return nil, nil
	}
	for _, k := range kinds {
		if choice != "auto" && choice != k.name {
			continue
		}
		if !k.supported {
			if choice == "auto" {
				continue
			}
			return nil, fmt.Errorf("this build has no %s gpu support", k.name)
		}
		backend, err := k.open(subtreeHeight)
		if err == nil {
			return backend, nil
		}
		if choice != "auto" {
			return nil, err
		}
		log("no %s gpu: %v", k.name, err)
	}
	if choice != "auto" {
		return nil, fmt.Errorf("unknown gpu %q", choice)
	}
	return nil, nil
}
