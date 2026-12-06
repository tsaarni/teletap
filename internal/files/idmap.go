package files

import (
	"bufio"
	"fmt"
	"os"
)

// idMap maps user or group IDs between a user namespace and the node, from /proc/<pid>/uid_map.
type idMap []idRange

type idRange struct {
	inside, outside, count uint32
}

// overflowID is the kernel's ID for an ID that has no mapping.
const overflowID = 65534

func readIDMap(file string) (idMap, error) {
	f, err := os.Open(file)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var m idMap
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r idRange
		if _, err := fmt.Sscan(sc.Text(), &r.inside, &r.outside, &r.count); err != nil {
			return nil, fmt.Errorf("%s: %q: %w", file, sc.Text(), err)
		}
		m = append(m, r)
	}
	return m, sc.Err()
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
