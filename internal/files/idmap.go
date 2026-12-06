package files

import (
	"fmt"
	"strings"
)

// idMap maps user or group IDs between a user namespace and the node, from /proc/<pid>/uid_map.
type idMap []idRange

type idRange struct {
	inside, outside, count uint32
}

// overflowID is the kernel's ID for an ID that has no mapping.
const overflowID = 65534

func readIDMap(proc int, name string) (idMap, error) {
	b, err := readAt(proc, name)
	if err != nil {
		return nil, err
	}
	var m idMap
	for line := range strings.Lines(strings.TrimSpace(string(b))) {
		var r idRange
		if _, err := fmt.Sscan(line, &r.inside, &r.outside, &r.count); err != nil {
			return nil, fmt.Errorf("%s: %q: %w", name, line, err)
		}
		m = append(m, r)
	}
	return m, nil
}

// inside returns the ID in the namespace of node ID id.
func (m idMap) inside(id uint32) int {
	for _, r := range m {
		if id >= r.outside && id-r.outside < r.count {
			return int(r.inside + id - r.outside)
		}
	}
	return overflowID
}

// outside returns the node ID of ID id in the namespace.
func (m idMap) outside(id int) (int, bool) {
	for _, r := range m {
		if id >= 0 && uint32(id) >= r.inside && uint32(id)-r.inside < r.count {
			return int(r.outside + uint32(id) - r.inside), true
		}
	}
	return 0, false
}
