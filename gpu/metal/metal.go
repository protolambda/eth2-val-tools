package metal

import "sync"

const DefaultSubtreeHeight = 10

type Backend struct {
	sync.Mutex
	name          string
	subtreeHeight int
}

func (m *Backend) Name() string {
	return "metal: " + m.name
}

func (m *Backend) SubtreeHeight() int {
	return m.subtreeHeight
}
