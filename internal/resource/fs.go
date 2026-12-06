package resource

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"golang.org/x/sys/unix"
)

// maxFiles bounds the directory entries one files pattern may walk.
const maxFiles = 100_000

var errTooMany = errors.New("too many files")

// statFilesystem reads the filesystem holding a path of the container, through root, the container's /proc/<pid>/root.
func statFilesystem(root, mountpoint string) (Filesystem, bool) {
	var st unix.Statfs_t
	if err := unix.Statfs(filepath.Join(root, mountpoint), &st); err != nil {
		return Filesystem{}, false
	}
	bs := uint64(st.Bsize)
	capacity, avail := st.Blocks*bs, st.Bavail*bs
	used := capacity - min(capacity, st.Bfree*bs)
	return Filesystem{Mountpoint: mountpoint, UsageBytes: used, AvailableBytes: avail, CapacityBytes: capacity}, true
}

// readFilesystems reads the filesystems holding mountpoints, paths of the container, with "*" expanded to
// its directory mounts on a disk. Unreadable paths are left out.
func readFilesystems(pid int, root string, mountpoints []string) []Filesystem {
	if len(mountpoints) == 0 {
		return nil
	}
	b, _ := os.ReadFile(fmt.Sprintf("%s/%d/mountinfo", procRoot, pid))
	mounts := parseMountinfo(string(b))
	var paths []string
	for _, mp := range mountpoints {
		if mp == "*" {
			paths = append(paths, diskMounts(pid, mounts)...)
		} else {
			paths = append(paths, mp)
		}
	}
	slices.Sort(paths)
	paths = slices.Compact(paths)
	var out []Filesystem
	for _, mp := range paths {
		if f, ok := statFilesystem(root, mp); ok {
			f.Device, _ = mountDisk(pid, mounts, mp)
			out = append(out, f)
		}
	}
	return out
}

// sizeFiles sums the sizes of the regular files in the container matching pattern. In the pattern, * and ?
// match within a path element and ** any number of elements.
func sizeFiles(root, pattern string) Files {
	out := Files{Pattern: pattern}
	elems := strings.Split(strings.Trim(pattern, "/"), "/")
	// Walk from the longest prefix without wildcards.
	fixed := 0
	for fixed < len(elems) && !strings.ContainsAny(elems[fixed], "*?[") {
		fixed++
	}
	start := filepath.Join(root, filepath.Join(elems[:fixed]...))
	walked := 0
	err := filepath.WalkDir(start, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if walked++; walked > maxFiles {
			return errTooMany
		}
		rel, _ := filepath.Rel(start, p)
		var relElems []string
		if rel != "." {
			relElems = strings.Split(rel, string(filepath.Separator))
		}
		if d.IsDir() {
			if !matchPrefix(elems[fixed:], relElems) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !matchElems(elems[fixed:], relElems) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		out.Count++
		out.SizeBytes += info.Size()
		if st, ok := info.Sys().(*unix.Stat_t); ok {
			out.DiskUsageBytes += st.Blocks * 512
		}
		return nil
	})
	switch {
	case errors.Is(err, errTooMany):
		out.Truncated = true
	case err != nil:
		out.Error = err.Error()
	}
	return out
}

// MatchPath reports whether the absolute path p matches pattern, where * and ? match within a path element
// and ** any number of elements.
func MatchPath(pattern, p string) bool {
	return matchElems(strings.Split(strings.Trim(pattern, "/"), "/"), strings.Split(strings.Trim(p, "/"), "/"))
}

// matchElems reports whether the path elements name match the pattern elements pat, where "**" matches
// zero or more elements.
func matchElems(pat, name []string) bool {
	if len(pat) == 0 {
		return len(name) == 0
	}
	if pat[0] == "**" {
		for i := 0; i <= len(name); i++ {
			if matchElems(pat[1:], name[i:]) {
				return true
			}
		}
		return false
	}
	if len(name) == 0 {
		return false
	}
	ok, _ := path.Match(pat[0], name[0])
	return ok && matchElems(pat[1:], name[1:])
}

// matchPrefix reports whether a directory with the elements dir can contain a match of pat.
func matchPrefix(pat, dir []string) bool {
	for i, d := range dir {
		if i >= len(pat) {
			return false
		}
		if pat[i] == "**" {
			return true
		}
		if ok, _ := path.Match(pat[i], d); !ok {
			return false
		}
	}
	return true
}
