package files

import (
	"archive/tar"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

// ErrUnsupportedEntry is returned for a tar entry that is not a file, directory, symlink or hard
// link.
var ErrUnsupportedEntry = errors.New("unsupported tar entry type")

// WriteTar writes file or directory name to w as a tar archive, entries relative to the
// directory. Symlinks below name are not followed. FIFOs, sockets and devices are left out.
func (r *Root) WriteTar(w io.Writer, name string) error {
	f, err := r.openat(name, unix.O_PATH)
	if err != nil {
		return err
	}
	defer f.Close()
	tw := tar.NewWriter(w)
	fi, err := f.Stat()
	switch {
	case err != nil:
		return err
	case fi.IsDir():
		err = r.tarDir(tw, int(f.Fd()), "")
	case fi.Mode().IsRegular():
		var rf *os.File
		if rf, err = reopen(f, unix.O_RDONLY); err == nil {
			err = r.tarFile(tw, rf, path.Base(name))
			rf.Close()
		}
	default:
		err = &os.PathError{Op: "read", Path: name, Err: ErrNotRegular}
	}
	if err != nil {
		return err
	}
	return tw.Close()
}

func (r *Root) tarDir(tw *tar.Writer, dir int, prefix string) error {
	es, err := r.readDir(dir)
	if err != nil {
		return err
	}
	for _, e := range es {
		n := e.Name
		e.Name = prefix + n
		switch e.Type {
		case "directory":
			sub, err := openat(dir, n, unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0, resolveBeneath)
			if errors.Is(err, unix.ENOENT) {
				continue
			}
			if err != nil {
				return err
			}
			if err = tw.WriteHeader(r.header(e, tar.TypeDir, e.Name+"/")); err == nil {
				err = r.tarDir(tw, int(sub.Fd()), e.Name+"/")
			}
			sub.Close()
			if err != nil {
				return err
			}
		case "symlink":
			h := r.header(e, tar.TypeSymlink, e.Name)
			h.Linkname = e.LinkTarget
			if err := tw.WriteHeader(h); err != nil {
				return err
			}
		case "file":
			f, err := openRegular(dir, n, unix.O_RDONLY|unix.O_NOFOLLOW, resolveBeneath)
			// A file removed or replaced since the directory was read is left out, as in readDir.
			if errors.Is(err, unix.ENOENT) || errors.Is(err, ErrNotRegular) {
				continue
			}
			if err != nil {
				return err
			}
			err = r.tarFile(tw, f, e.Name)
			f.Close()
			if err != nil {
				return err
			}
		}
	}
	return nil
}

func (r *Root) tarFile(tw *tar.Writer, f *os.File, name string) error {
	e, err := r.entry(int(f.Fd()), "", name)
	if err != nil {
		return err
	}
	h := r.header(e, tar.TypeReg, name)
	if err := tw.WriteHeader(h); err != nil {
		return err
	}
	// The header has the size at stat. A file that grows is cut there, one that shrinks fails.
	if _, err := io.CopyN(tw, f, h.Size); err != nil {
		return fmt.Errorf("%s: %w", name, err)
	}
	return nil
}

func (r *Root) header(e Entry, typ byte, name string) *tar.Header {
	var mode int64
	fmt.Sscanf(e.Mode, "%o", &mode)
	h := &tar.Header{
		Typeflag: typ, Name: name, Mode: mode, Uid: e.UID, Gid: e.GID, ModTime: e.Modified,
		Format: tar.FormatPAX,
	}
	if typ == tar.TypeReg {
		h.Size = e.SizeBytes
	}
	return h
}

// ExtractTar extracts tar archive src into directory name, creating it. Entries keep their modes
// and modification times, and get the owner of a, default root. They cannot reach outside name.
func (r *Root) ExtractTar(name string, src io.Reader, a Attrs) error {
	owner := Attrs{UID: a.UID, GID: a.GID}.orDefault(0)
	if err := r.checkOwner("extract", name, owner); err != nil {
		return err
	}
	d, err := r.mkdirAll(r.fd, name, resolveInRoot, owner)
	if err != nil {
		return err
	}
	defer d.Close()
	var dirs []*tar.Header
	tr := tar.NewReader(src)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if err := r.extract(int(d.Fd()), h, tr, owner); err != nil {
			return fmt.Errorf("%.100s: %w", h.Name, err)
		}
		if h.Typeflag == tar.TypeDir {
			dirs = append(dirs, h)
		}
	}
	// Each entry written into a directory changes its time, so directories get theirs last.
	for _, h := range dirs {
		if err := dirTime(int(d.Fd()), h); err != nil {
			return fmt.Errorf("%s: %w", h.Name, err)
		}
	}
	return nil
}

// dirTime sets the modification time of directory h.Name under dir. The name may have changed
// since extraction, so it is opened without following symlinks.
func dirTime(dir int, h *tar.Header) error {
	parts := splitPath(h.Name)
	if len(parts) == 0 {
		return nil
	}
	d, err := openat(dir, strings.Join(parts, "/"), unix.O_PATH|unix.O_DIRECTORY|unix.O_NOFOLLOW, 0, resolveBeneath)
	if err != nil {
		return err
	}
	defer d.Close()
	// An O_PATH fd has no futimens, its /proc/self/fd link does.
	if err := unix.UtimesNanoAt(unix.AT_FDCWD, fmt.Sprintf("/proc/self/fd/%d", d.Fd()), times(h.ModTime), 0); err != nil {
		return &os.PathError{Op: "utimes", Path: h.Name, Err: err}
	}
	return nil
}

// times returns the access time now and modification time mtime, for utimensat.
func times(mtime time.Time) []unix.Timespec {
	return []unix.Timespec{unix.NsecToTimespec(time.Now().UnixNano()), unix.NsecToTimespec(mtime.UnixNano())}
}

func (r *Root) extract(dir int, h *tar.Header, src io.Reader, owner Attrs) error {
	if len(h.Name) > unix.PathMax {
		return unix.ENAMETOOLONG
	}
	// The reader expands a sparse file, so a small archive could write terabytes.
	for k := range h.PAXRecords {
		if strings.HasPrefix(k, "GNU.sparse.") {
			return fmt.Errorf("%w: sparse file", ErrUnsupportedEntry)
		}
	}
	parts := splitPath(h.Name)
	if len(parts) == 0 {
		return nil
	}
	name := strings.Join(parts, "/")
	mode := uint32(h.Mode) & 07777
	withMode := owner
	withMode.Mode = &mode
	if h.Typeflag == tar.TypeDir {
		d, err := r.mkdirAll(dir, name, resolveBeneath, owner)
		if err != nil {
			return err
		}
		defer d.Close()
		return r.apply(int(d.Fd()), name, withMode)
	}
	parent, err := r.mkdirAll(dir, path.Dir(name), resolveBeneath, owner)
	if err != nil {
		return err
	}
	defer parent.Close()
	pfd, base := int(parent.Fd()), parts[len(parts)-1]
	switch h.Typeflag {
	case tar.TypeReg:
		err = r.writeFile(pfd, base, resolveBeneath, src, withMode)
	case tar.TypeSymlink:
		err = r.symlink(pfd, base, h.Linkname, owner)
	case tar.TypeLink:
		return link(dir, h.Linkname, pfd, base)
	default:
		return fmt.Errorf("%w %q", ErrUnsupportedEntry, h.Typeflag)
	}
	if err != nil {
		return err
	}
	if err := unix.UtimesNanoAt(pfd, base, times(h.ModTime), unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return &os.PathError{Op: "utimes", Path: name, Err: err}
	}
	return nil
}

// link creates hard link name in directory dir to target, a path below directory root.
func link(root int, target string, dir int, name string) error {
	target = strings.Join(splitPath(target), "/")
	old, err := openat(root, path.Dir(target), unix.O_PATH|unix.O_DIRECTORY, 0, resolveBeneath)
	if err != nil {
		return err
	}
	defer old.Close()
	if err := replace(dir, name); err != nil {
		return err
	}
	if err := unix.Linkat(int(old.Fd()), path.Base(target), dir, name, 0); err != nil {
		return &os.PathError{Op: "link", Path: name, Err: err}
	}
	return nil
}
