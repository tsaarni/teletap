package inject

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/tsaarni/teletap/internal/sysnames"
)

// fileArg says where a syscall names its file: an fd argument, or a path argument relative to a dirfd
// argument (-1 for the working directory).
type fileArg struct {
	fd, dirfd, path int
}

func fdArg(i int) fileArg          { return fileArg{fd: i, dirfd: -1, path: -1} }
func pathArg(dirfd, i int) fileArg { return fileArg{fd: -1, dirfd: dirfd, path: i} }

// fileArgs are the syscalls that `paths` can narrow, by name. Names missing on the node's architecture
// are left out of fileArgsByNr.
var fileArgs = map[string]fileArg{
	"open": pathArg(-1, 0), "creat": pathArg(-1, 0), "openat": pathArg(0, 1), "openat2": pathArg(0, 1),
	"stat": pathArg(-1, 0), "lstat": pathArg(-1, 0), "newfstatat": pathArg(0, 1), "statx": pathArg(0, 1),
	"statfs": pathArg(-1, 0), "access": pathArg(-1, 0), "faccessat": pathArg(0, 1), "faccessat2": pathArg(0, 1),
	"readlink": pathArg(-1, 0), "readlinkat": pathArg(0, 1),
	"unlink": pathArg(-1, 0), "unlinkat": pathArg(0, 1), "rmdir": pathArg(-1, 0),
	"mkdir": pathArg(-1, 0), "mkdirat": pathArg(0, 1), "mknod": pathArg(-1, 0), "mknodat": pathArg(0, 1),
	"rename": pathArg(-1, 0), "renameat": pathArg(0, 1), "renameat2": pathArg(0, 1),
	"link": pathArg(-1, 0), "linkat": pathArg(0, 1), "symlink": pathArg(-1, 1), "symlinkat": pathArg(1, 2),
	"chmod": pathArg(-1, 0), "fchmodat": pathArg(0, 1), "fchmodat2": pathArg(0, 1),
	"chown": pathArg(-1, 0), "lchown": pathArg(-1, 0), "fchownat": pathArg(0, 1),
	"truncate": pathArg(-1, 0), "utimensat": pathArg(0, 1), "utime": pathArg(-1, 0), "utimes": pathArg(-1, 0),
	"execve": pathArg(-1, 0), "execveat": pathArg(0, 1), "chdir": pathArg(-1, 0), "chroot": pathArg(-1, 0),
	"getxattr": pathArg(-1, 0), "lgetxattr": pathArg(-1, 0), "setxattr": pathArg(-1, 0),
	"lsetxattr": pathArg(-1, 0), "listxattr": pathArg(-1, 0), "llistxattr": pathArg(-1, 0),
	"removexattr": pathArg(-1, 0), "lremovexattr": pathArg(-1, 0), "inotify_add_watch": pathArg(-1, 1),

	"read": fdArg(0), "write": fdArg(0), "pread64": fdArg(0), "pwrite64": fdArg(0),
	"readv": fdArg(0), "writev": fdArg(0), "preadv": fdArg(0), "pwritev": fdArg(0),
	"preadv2": fdArg(0), "pwritev2": fdArg(0), "fsync": fdArg(0), "fdatasync": fdArg(0),
	"sync_file_range": fdArg(0), "syncfs": fdArg(0), "ftruncate": fdArg(0), "fallocate": fdArg(0),
	"fstat": fdArg(0), "fstatfs": fdArg(0), "flock": fdArg(0), "fcntl": fdArg(0), "ioctl": fdArg(0),
	"lseek": fdArg(0), "getdents": fdArg(0), "getdents64": fdArg(0), "fadvise64": fdArg(0),
	"readahead": fdArg(0), "fchmod": fdArg(0), "fchown": fdArg(0), "fchdir": fdArg(0),
	"fgetxattr": fdArg(0), "fsetxattr": fdArg(0), "flistxattr": fdArg(0), "fremovexattr": fdArg(0),
	"copy_file_range": fdArg(0), "close": fdArg(0), "mmap": fdArg(4),
}

var fileArgsByNr = func() map[uint32]fileArg {
	m := map[uint32]fileArg{}
	for name, a := range fileArgs {
		if nr, ok := sysnames.SyscallNumber(name); ok {
			m[nr] = a
		}
	}
	return m
}()

// HasFileArg reports whether a syscall takes a path or file descriptor that a rule's Paths can match.
func HasFileArg(nr uint32) bool {
	_, ok := fileArgsByNr[nr]
	return ok
}

// filePath returns the file a syscall entry names, as an absolute path in the process's mount namespace,
// or "" if it names none (a socket, a pipe, an unreadable argument).
func filePath(tid, pid int, nr uint32, args []uint64) string {
	a, ok := fileArgsByNr[nr]
	if !ok {
		return ""
	}
	if a.fd >= 0 {
		return fdPath(pid, int32(args[a.fd]))
	}
	p, err := readString(pid, uintptr(args[a.path]))
	if err != nil {
		return ""
	}
	if path.IsAbs(p) {
		return path.Clean(p)
	}
	var base string
	if a.dirfd >= 0 && int32(args[a.dirfd]) != unix.AT_FDCWD {
		base = fdPath(pid, int32(args[a.dirfd]))
	} else {
		// The working directory is per thread with clone(CLONE_THREAD) but without CLONE_FS.
		base, _ = os.Readlink(fmt.Sprintf("/proc/%d/cwd", tid))
	}
	if !path.IsAbs(base) {
		return ""
	}
	return path.Join(base, p)
}

// fdPath returns the path of a file descriptor of the process. The kernel shows it in the process's mount
// namespace.
func fdPath(pid int, fd int32) string {
	if fd < 0 {
		return ""
	}
	p, err := os.Readlink(fmt.Sprintf("/proc/%d/fd/%d", pid, fd))
	if err != nil || !path.IsAbs(p) {
		return ""
	}
	return strings.TrimSuffix(p, " (deleted)")
}

// readString reads a NUL-terminated string of at most PATH_MAX bytes from the process's memory, up to
// each page end, so an unmapped page after the string is not an error.
func readString(pid int, addr uintptr) (string, error) {
	const pathMax, page = 4096, 4096
	var out []byte
	for len(out) < pathMax {
		n := min(page-int(addr%page), pathMax-len(out))
		buf := make([]byte, n)
		got, err := unix.ProcessVMReadv(pid, []unix.Iovec{{Base: &buf[0], Len: uint64(n)}},
			[]unix.RemoteIovec{{Base: addr, Len: n}}, 0)
		if err != nil {
			return "", err
		}
		if got == 0 {
			return "", unix.EFAULT
		}
		if i := bytes.IndexByte(buf[:got], 0); i >= 0 {
			return string(append(out, buf[:i]...)), nil
		}
		out = append(out, buf[:got]...)
		addr += uintptr(got)
	}
	return "", unix.ENAMETOOLONG
}
