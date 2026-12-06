// Package files reads and changes files in a container's filesystem from the node, through
// /proc/<pid>/root, so the container needs no tools of its own.
package files

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"slices"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// Root is the filesystem of a container as its process sees it, with its mounts. Absolute
// symlinks and ".." stay inside it.
type Root struct {
	fd       int
	uid, gid idMap
}

// Attrs are a file's mode and owner IDs in the container. Nil keeps a field, or for a new file is
// 0644 (0755 for a directory) and root.
type Attrs struct {
	Mode     *uint32
	UID, GID *int
}

// Entry describes a file. Mode is the permission bits with setuid, setgid and sticky. Entries is
// set only for a listed directory.
type Entry struct {
	Name       string    `json:"name"`
	Type       string    `json:"type"`
	SizeBytes  int64     `json:"size_bytes"`
	Mode       string    `json:"mode"`
	UID        int       `json:"uid"`
	GID        int       `json:"gid"`
	Modified   time.Time `json:"modified"`
	LinkTarget string    `json:"link_target,omitempty"`
	Entries    []Entry   `json:"entries,omitzero"`
}

var (
	// ErrNotRegular is returned when a file is read or written whole but is not a regular file.
	ErrNotRegular = errors.New("not a regular file")
	// ErrUnmapped is returned for an owner ID that the container's user namespace does not map.
	ErrUnmapped = errors.New("not mapped in the container's user namespace")
	// ErrSymlinkMode is returned when a mode is set on a symlink.
	ErrSymlinkMode = errors.New("a symlink has no mode")
	// ErrRoot is returned when the root directory is removed, moved or replaced.
	ErrRoot = errors.New("the root directory cannot be removed, moved or replaced")
	// ErrGone is returned by Open when the container's process is no longer running.
	ErrGone = errors.New("the process is not running")
)

const (
	resolveInRoot  = unix.RESOLVE_IN_ROOT | unix.RESOLVE_NO_MAGICLINKS
	resolveBeneath = unix.RESOLVE_BENEATH | unix.RESOLVE_NO_MAGICLINKS
)

// Open opens the root filesystem of process pid in cgroup v2 path cgroup. It fails with ErrGone
// if the process has exited or its PID is reused.
func Open(pid int, cgroup string) (*Root, error) {
	name := fmt.Sprintf("/proc/%d", pid)
	proc, err := unix.Open(name, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("process %d: %w", pid, ErrGone)
	}
	defer unix.Close(proc)
	// Reads through the fd of /proc/<pid> fail once the process exits, so a new process with the
	// same PID cannot pass the check.
	b, err := readAt(proc, "cgroup")
	if err != nil || !slices.Contains(strings.Split(string(b), "\n"), "0::"+cgroup) {
		return nil, fmt.Errorf("process %d: %w", pid, ErrGone)
	}
	return open(proc)
}

// open opens the root filesystem and ID maps of the process whose /proc directory is open at
// proc.
func open(proc int) (*Root, error) {
	uid, err := readIDMap(proc, "uid_map")
	if err != nil {
		return nil, err
	}
	gid, err := readIDMap(proc, "gid_map")
	if err != nil {
		return nil, err
	}
	fd, err := unix.Openat(proc, "root", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: "root", Err: err}
	}
	return &Root{fd: fd, uid: uid, gid: gid}, nil
}

// readAt reads file name in directory dir.
func readAt(dir int, name string) ([]byte, error) {
	fd, err := unix.Openat(dir, name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	return io.ReadAll(f)
}

func (r *Root) Close() error {
	return unix.Close(r.fd)
}

func (r *Root) openat(name string, flags int) (*os.File, error) {
	return openat(r.fd, name, flags, 0, resolveInRoot)
}

func openat(dir int, name string, flags int, mode uint32, resolve uint64) (*os.File, error) {
	flags |= unix.O_CLOEXEC
	// openat2 refuses O_PATH with flags that open(2) would ignore.
	if flags&unix.O_PATH == 0 {
		flags |= unix.O_NOCTTY
	}
	fd, err := unix.Openat2(dir, name, &unix.OpenHow{
		Flags:   uint64(flags),
		Mode:    uint64(mode),
		Resolve: resolve,
	})
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: name, Err: err}
	}
	return os.NewFile(uintptr(fd), name), nil
}

// parent opens the directory of name and returns it with the base name. It fails with ErrRoot for
// the root directory.
func (r *Root) parent(name string) (*os.File, string, error) {
	dir, base := path.Split(path.Clean("/" + name))
	if base == "" {
		return nil, "", &os.PathError{Op: "open", Path: name, Err: ErrRoot}
	}
	d, err := r.openat(dir, unix.O_PATH|unix.O_DIRECTORY)
	return d, base, err
}

// Stat describes the file at name, following symlinks.
func (r *Root) Stat(name string) (Entry, error) {
	return r.stat(name, false)
}

// List describes the file at name, following symlinks, with the entries of a directory.
func (r *Root) List(name string) (Entry, error) {
	return r.stat(name, true)
}

func (r *Root) stat(name string, list bool) (Entry, error) {
	f, err := r.openat(name, unix.O_PATH)
	if err != nil {
		return Entry{}, err
	}
	defer f.Close()
	e, err := r.entry(int(f.Fd()), "", path.Base(name))
	if err != nil || !list || e.Type != "directory" {
		return e, err
	}
	e.Entries, err = r.readDir(int(f.Fd()))
	return e, err
}

// Lstat describes the file at name, without following a symlink at name.
func (r *Root) Lstat(name string) (Entry, error) {
	d, base, err := r.parent(name)
	if errors.Is(err, ErrRoot) {
		return r.entry(r.fd, "", "/")
	}
	if err != nil {
		return Entry{}, err
	}
	defer d.Close()
	return r.entry(int(d.Fd()), base, base)
}

// readDir describes the files of directory dir, sorted by name, without following symlinks.
func (r *Root) readDir(dir int) ([]Entry, error) {
	d, err := openat(dir, ".", unix.O_RDONLY|unix.O_DIRECTORY, 0, resolveBeneath)
	if err != nil {
		return nil, err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return nil, err
	}
	slices.Sort(names)
	out := make([]Entry, 0, len(names))
	for _, n := range names {
		e, err := r.entry(dir, n, n)
		// A file removed since the directory was read is left out.
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, nil
}

// entry describes file name in directory dir without following a symlink, or dir itself if name
// is empty.
func (r *Root) entry(dir int, name, display string) (Entry, error) {
	var st unix.Stat_t
	flags := unix.AT_SYMLINK_NOFOLLOW
	if name == "" {
		flags |= unix.AT_EMPTY_PATH
	}
	if err := unix.Fstatat(dir, name, &st, flags); err != nil {
		return Entry{}, &os.PathError{Op: "stat", Path: display, Err: err}
	}
	e := Entry{
		Name:      display,
		Type:      fileType(st.Mode),
		SizeBytes: st.Size,
		Mode:      fmt.Sprintf("%04o", st.Mode&07777),
		UID:       r.uid.inside(st.Uid),
		GID:       r.gid.inside(st.Gid),
		Modified:  time.Unix(st.Mtim.Unix()).UTC(),
	}
	if e.Type == "symlink" {
		e.LinkTarget, _ = readlinkat(dir, name)
	}
	return e, nil
}

func fileType(mode uint32) string {
	switch mode & unix.S_IFMT {
	case unix.S_IFREG:
		return "file"
	case unix.S_IFDIR:
		return "directory"
	case unix.S_IFLNK:
		return "symlink"
	case unix.S_IFIFO:
		return "fifo"
	case unix.S_IFSOCK:
		return "socket"
	case unix.S_IFCHR:
		return "char_device"
	case unix.S_IFBLK:
		return "block_device"
	}
	return "unknown"
}

func readlinkat(dir int, name string) (string, error) {
	buf := make([]byte, unix.PathMax)
	n, err := unix.Readlinkat(dir, name, buf)
	if err != nil {
		return "", err
	}
	return string(buf[:n]), nil
}

// OpenFile opens regular file name for reading. It returns ErrNotRegular for other files.
func (r *Root) OpenFile(name string) (*os.File, error) {
	return openRegular(r.fd, name, unix.O_RDONLY, resolveInRoot)
}

// openRegular opens regular file name under dir with flags, or returns ErrNotRegular. Opening a
// FIFO blocks and opening a device can act, so the type is checked first.
func openRegular(dir int, name string, flags int, resolve uint64) (*os.File, error) {
	p, err := openat(dir, name, unix.O_PATH|flags&unix.O_NOFOLLOW, 0, resolve)
	if err != nil {
		return nil, err
	}
	defer p.Close()
	var st unix.Stat_t
	if err := unix.Fstat(int(p.Fd()), &st); err != nil {
		return nil, &os.PathError{Op: "stat", Path: name, Err: err}
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG {
		return nil, &os.PathError{Op: "open", Path: name, Err: ErrNotRegular}
	}
	return reopen(p, flags&^unix.O_NOFOLLOW)
}

// reopen opens the file open at O_PATH fd f again with flags. Its /proc/self/fd link is the same
// file even if its name has changed.
func reopen(f *os.File, flags int) (*os.File, error) {
	fd, err := unix.Open(fmt.Sprintf("/proc/self/fd/%d", f.Fd()), flags|unix.O_CLOEXEC|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: f.Name(), Err: err}
	}
	return os.NewFile(uintptr(fd), f.Name()), nil
}

// WriteFile writes src to file name, in place if it exists, following symlinks. Missing
// directories are created with the owner of a.
func (r *Root) WriteFile(name string, src io.Reader, a Attrs) error {
	if err := r.checkOwner("write", name, a); err != nil {
		return err
	}
	if err := r.mkdirParents(name, a); err != nil {
		return err
	}
	return r.writeFile(r.fd, name, resolveInRoot, src, a)
}

// writeFile writes file name under directory dir. See WriteFile.
func (r *Root) writeFile(dir int, name string, resolve uint64, src io.Reader, a Attrs) error {
	// O_EXCL tells whether the file is new. A symlink fails it and is followed on the second try.
	f, err := openat(dir, name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL, 0o600, resolve)
	created := err == nil
	if errors.Is(err, unix.EEXIST) {
		f, err = openRegular(dir, name, unix.O_WRONLY, resolve)
	}
	if err != nil {
		return err
	}
	defer f.Close()
	if created {
		a = a.orDefault(0o644)
	} else if err := f.Truncate(0); err != nil {
		return err
	}
	if err := r.apply(int(f.Fd()), name, a); err != nil {
		return err
	}
	if _, err := io.Copy(f, src); err != nil {
		return err
	}
	return f.Close()
}

// Mkdir creates directory name with its missing parents. An existing directory is not an error
// and gets the attributes that a sets.
func (r *Root) Mkdir(name string, a Attrs) error {
	if err := r.checkOwner("mkdir", name, a); err != nil {
		return err
	}
	if path.Clean("/"+name) == "/" {
		return r.SetAttrs("/", a, false)
	}
	if err := r.mkdirParents(name, a); err != nil {
		return err
	}
	d, base, err := r.parent(name)
	if err != nil {
		return err
	}
	defer d.Close()
	err = r.mkdir(int(d.Fd()), base, a)
	if !errors.Is(err, unix.EEXIST) {
		return err
	}
	if e, serr := r.entry(int(d.Fd()), base, base); serr != nil || e.Type != "directory" {
		return err
	}
	return r.applyAt(int(d.Fd()), base, a)
}

// mkdirParents creates the missing parent directories of name with the owner of a.
func (r *Root) mkdirParents(name string, a Attrs) error {
	d, err := r.mkdirAll(r.fd, path.Dir(path.Clean("/"+name)), resolveInRoot, a)
	if err != nil {
		return err
	}
	return d.Close()
}

// mkdirAll opens directory name under dir, creating it and its missing parents with mode 0755 and
// the owner of a.
func (r *Root) mkdirAll(dir int, name string, resolve uint64, a Attrs) (*os.File, error) {
	owner := Attrs{UID: a.UID, GID: a.GID}
	d, err := openat(dir, ".", unix.O_PATH|unix.O_DIRECTORY, 0, resolve)
	if err != nil {
		return nil, err
	}
	for _, part := range splitPath(name) {
		next, err := openat(int(d.Fd()), part, unix.O_PATH|unix.O_DIRECTORY, 0, resolve)
		if errors.Is(err, unix.ENOENT) {
			if err = r.mkdir(int(d.Fd()), part, owner); err == nil || errors.Is(err, unix.EEXIST) {
				next, err = openat(int(d.Fd()), part, unix.O_PATH|unix.O_DIRECTORY, 0, resolve)
			}
		}
		d.Close()
		if err != nil {
			return nil, err
		}
		d = next
	}
	return d, nil
}

// mkdir creates directory name in directory dir with the attributes of a, or the defaults.
func (r *Root) mkdir(dir int, name string, a Attrs) error {
	if err := unix.Mkdirat(dir, name, 0o700); err != nil {
		return &os.PathError{Op: "mkdir", Path: name, Err: err}
	}
	return r.applyAt(dir, name, a.orDefault(0o755))
}

// Symlink creates symlink name pointing to target, replacing a file that is not a directory.
// Missing directories are created. The target is not checked and resolves in the container.
func (r *Root) Symlink(name, target string, a Attrs) error {
	if a.Mode != nil {
		return &os.PathError{Op: "symlink", Path: name, Err: ErrSymlinkMode}
	}
	if err := r.checkOwner("symlink", name, a); err != nil {
		return err
	}
	if err := r.mkdirParents(name, a); err != nil {
		return err
	}
	d, base, err := r.parent(name)
	if err != nil {
		return err
	}
	defer d.Close()
	return r.symlink(int(d.Fd()), base, target, a)
}

func (r *Root) symlink(dir int, name, target string, a Attrs) error {
	if err := replace(dir, name); err != nil {
		return err
	}
	if err := unix.Symlinkat(target, dir, name); err != nil {
		return &os.PathError{Op: "symlink", Path: name, Err: err}
	}
	return r.applyAt(dir, name, a.orDefault(0))
}

// replace removes file name in directory dir, if it is there. A directory is not removed.
func replace(dir int, name string) error {
	err := unix.Unlinkat(dir, name, 0)
	if err == nil || errors.Is(err, unix.ENOENT) {
		return nil
	}
	return &os.PathError{Op: "remove", Path: name, Err: err}
}

// SetAttrs sets the mode and owner of file name, not following a symlink at name. With recursive,
// it sets them below a directory too, except the mode of symlinks.
func (r *Root) SetAttrs(name string, a Attrs, recursive bool) error {
	if err := r.checkOwner("chown", name, a); err != nil {
		return err
	}
	f, err := r.openNoFollow(name)
	if err != nil {
		return err
	}
	defer f.Close()
	if !recursive {
		return r.apply(int(f.Fd()), name, a)
	}
	return r.setAttrsAll(int(f.Fd()), name, a)
}

func (r *Root) openNoFollow(name string) (*os.File, error) {
	d, base, err := r.parent(name)
	if errors.Is(err, ErrRoot) {
		return r.openat("/", unix.O_PATH)
	}
	if err != nil {
		return nil, err
	}
	defer d.Close()
	return openat(int(d.Fd()), base, unix.O_PATH|unix.O_NOFOLLOW, 0, resolveBeneath)
}

func (r *Root) setAttrsAll(fd int, name string, a Attrs) error {
	e, err := r.entry(fd, "", name)
	if err != nil {
		return err
	}
	if e.Type == "symlink" {
		a.Mode = nil
	}
	if err := r.apply(fd, name, a); err != nil || e.Type != "directory" {
		return err
	}
	children, err := r.readDir(fd)
	if err != nil {
		return err
	}
	for _, c := range children {
		f, err := openat(fd, c.Name, unix.O_PATH|unix.O_NOFOLLOW, 0, resolveBeneath)
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return err
		}
		err = r.setAttrsAll(int(f.Fd()), path.Join(name, c.Name), a)
		f.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// applyAt sets the attributes of a on file name in directory dir, not following a symlink.
func (r *Root) applyAt(dir int, name string, a Attrs) error {
	f, err := openat(dir, name, unix.O_PATH|unix.O_NOFOLLOW, 0, resolveBeneath)
	if err != nil {
		return err
	}
	defer f.Close()
	return r.apply(int(f.Fd()), name, a)
}

// apply sets the attributes of a on the file open at fd. Through the fd, a symlink swapped in
// cannot point the change at a file of the node.
func (r *Root) apply(fd int, name string, a Attrs) error {
	if a.UID != nil || a.GID != nil {
		uid, gid, err := r.nodeOwner(a)
		if err != nil {
			return &os.PathError{Op: "chown", Path: name, Err: err}
		}
		if err := unix.Fchownat(fd, "", uid, gid, unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW); err != nil {
			return &os.PathError{Op: "chown", Path: name, Err: err}
		}
	}
	if a.Mode == nil {
		return nil
	}
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &os.PathError{Op: "stat", Path: name, Err: err}
	}
	if st.Mode&unix.S_IFMT == unix.S_IFLNK {
		return &os.PathError{Op: "chmod", Path: name, Err: ErrSymlinkMode}
	}
	// chown clears setuid and setgid bits, so the mode is set after it. An O_PATH fd has no
	// fchmod, its /proc/self/fd link does.
	if err := unix.Chmod(fmt.Sprintf("/proc/self/fd/%d", fd), *a.Mode&07777); err != nil {
		return &os.PathError{Op: "chmod", Path: name, Err: err}
	}
	return nil
}

// orDefault returns a with the defaults of a new file for unset fields: mode, unless 0, and
// owner 0.
func (a Attrs) orDefault(mode uint32) Attrs {
	zero := 0
	if a.Mode == nil && mode != 0 {
		a.Mode = &mode
	}
	if a.UID == nil {
		a.UID = &zero
	}
	if a.GID == nil {
		a.GID = &zero
	}
	return a
}

// checkOwner returns an error for an owner in a that the container's user namespace does not map,
// before a change is made.
func (r *Root) checkOwner(op, name string, a Attrs) error {
	if _, _, err := r.nodeOwner(a); err != nil {
		return &os.PathError{Op: op, Path: name, Err: err}
	}
	return nil
}

// nodeOwner returns the node's IDs of the owner of a, -1 for one that a leaves unset.
func (r *Root) nodeOwner(a Attrs) (uid, gid int, err error) {
	uid, gid = -1, -1
	var ok bool
	if a.UID != nil {
		if uid, ok = r.uid.outside(*a.UID); !ok {
			return 0, 0, fmt.Errorf("uid %d: %w", *a.UID, ErrUnmapped)
		}
	}
	if a.GID != nil {
		if gid, ok = r.gid.outside(*a.GID); !ok {
			return 0, 0, fmt.Errorf("gid %d: %w", *a.GID, ErrUnmapped)
		}
	}
	return uid, gid, nil
}

// Remove removes file, symlink or empty directory name, and with recursive also a directory with
// its contents. It does not follow a symlink at name.
func (r *Root) Remove(name string, recursive bool) error {
	d, base, err := r.parent(name)
	if err != nil {
		return err
	}
	defer d.Close()
	return removeAt(int(d.Fd()), base, recursive)
}

func removeAt(dir int, name string, recursive bool) error {
	err := unix.Unlinkat(dir, name, 0)
	if errors.Is(err, unix.EISDIR) {
		err = unix.Unlinkat(dir, name, unix.AT_REMOVEDIR)
		if errors.Is(err, unix.ENOTEMPTY) && recursive {
			if err := removeContents(dir, name); err != nil {
				return err
			}
			err = unix.Unlinkat(dir, name, unix.AT_REMOVEDIR)
		}
	}
	if err != nil {
		return &os.PathError{Op: "remove", Path: name, Err: err}
	}
	return nil
}

func removeContents(dir int, name string) error {
	d, err := openat(dir, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0, resolveBeneath)
	if err != nil {
		return err
	}
	defer d.Close()
	names, err := d.Readdirnames(-1)
	if err != nil {
		return err
	}
	for _, n := range names {
		if err := removeAt(int(d.Fd()), n, true); err != nil && !errors.Is(err, unix.ENOENT) {
			return err
		}
	}
	return nil
}

// Move renames file name to to, replacing a file there as rename(2) does, and creates the missing
// directories of to. Both must be on the same filesystem.
func (r *Root) Move(name, to string) error {
	from, fromBase, err := r.parent(name)
	if err != nil {
		return err
	}
	defer from.Close()
	if _, err := r.entry(int(from.Fd()), fromBase, name); err != nil {
		return err
	}
	if len(splitPath(to)) == 0 {
		return &os.PathError{Op: "rename", Path: to, Err: ErrRoot}
	}
	if err := r.mkdirParents(to, Attrs{}); err != nil {
		return err
	}
	dst, dstBase, err := r.parent(to)
	if err != nil {
		return err
	}
	defer dst.Close()
	if err := unix.Renameat(int(from.Fd()), fromBase, int(dst.Fd()), dstBase); err != nil {
		return &os.LinkError{Op: "rename", Old: name, New: to, Err: err}
	}
	return nil
}

// splitPath returns the components of name, without "." and "..": a cleaned absolute path has
// none.
func splitPath(name string) []string {
	p := strings.Trim(path.Clean("/"+name), "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}
