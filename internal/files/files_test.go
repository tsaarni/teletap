package files

import (
	"archive/tar"
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// testRoot returns a Root on a temporary directory with identity ID maps, and a file outside the
// root.
func testRoot(t *testing.T) (*Root, string) {
	t.Helper()
	tmp := t.TempDir()
	proc, root := filepath.Join(tmp, "proc"), filepath.Join(tmp, "root")
	must(t, os.Mkdir(proc, 0o755))
	must(t, os.MkdirAll(filepath.Join(root, "etc/app"), 0o755))
	must(t, os.WriteFile(filepath.Join(root, "etc/app/config"), []byte("a=1\n"), 0o640))
	must(t, os.Symlink("/etc/app/config", filepath.Join(root, "etc/link")))
	must(t, os.Symlink("../../outside", filepath.Join(root, "etc/up")))
	must(t, os.WriteFile(filepath.Join(tmp, "outside"), []byte("secret"), 0o644))
	must(t, os.WriteFile(filepath.Join(proc, "uid_map"), []byte("         0          0 4294967295\n"), 0o644))
	must(t, os.WriteFile(filepath.Join(proc, "gid_map"), []byte("         0          0 4294967295\n"), 0o644))
	must(t, os.Symlink(root, filepath.Join(proc, "root")))
	pfd, err := unix.Open(proc, unix.O_PATH|unix.O_DIRECTORY, 0)
	must(t, err)
	defer unix.Close(pfd)
	r, err := open(pfd)
	must(t, err)
	t.Cleanup(func() { r.Close() })
	return r, root
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func readAll(t *testing.T, r *Root, name string) string {
	t.Helper()
	f, err := r.OpenFile(name)
	must(t, err)
	defer f.Close()
	b, err := io.ReadAll(f)
	must(t, err)
	return string(b)
}

func TestSymlinksStayInRoot(t *testing.T) {
	r, _ := testRoot(t)
	if got := readAll(t, r, "/etc/link"); got != "a=1\n" {
		t.Errorf("absolute symlink: got %q", got)
	}
	if _, err := r.OpenFile("/etc/up"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("symlink out of the root: got %v, want not exist", err)
	}
	if _, err := r.OpenFile("/../outside"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("dot-dot out of the root: got %v, want not exist", err)
	}
	if _, err := r.OpenFile("/etc"); !errors.Is(err, ErrNotRegular) {
		t.Errorf("directory: got %v, want ErrNotRegular", err)
	}
}

func ptr[T any](v T) *T { return &v }

func mode(m uint32) Attrs { return Attrs{Mode: &m} }

func needRoot(t *testing.T) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root to chown")
	}
}

func lstat(t *testing.T, r *Root, name string) Entry {
	t.Helper()
	e, err := r.Lstat(name)
	must(t, err)
	return e
}

func TestList(t *testing.T) {
	r, _ := testRoot(t)
	e, err := r.List("/etc")
	must(t, err)
	var got []string
	for _, e := range e.Entries {
		got = append(got, e.Name+" "+e.Type+" "+e.Mode+" "+e.LinkTarget)
	}
	want := []string{"app directory 0755 ", "link symlink 0777 /etc/app/config", "up symlink 0777 ../../outside"}
	if e.Type != "directory" || !slices.Equal(got, want) {
		t.Errorf("got %s %q, want directory %q", e.Type, got, want)
	}
	e, err = r.List("/etc/link")
	must(t, err)
	if e.Type != "file" || e.SizeBytes != 4 || e.Mode != "0640" || e.Entries != nil {
		t.Errorf("file through symlink: got %+v", e)
	}
	if e := lstat(t, r, "/etc/link"); e.Type != "symlink" {
		t.Errorf("Lstat of a symlink: got %+v", e)
	}
	if e := lstat(t, r, "/"); e.Name != "/" || e.Type != "directory" {
		t.Errorf("Lstat of the root: got %+v", e)
	}
}

func TestWriteFile(t *testing.T) {
	needRoot(t)
	r, root := testRoot(t)
	a := Attrs{Mode: ptr(uint32(0o600)), UID: ptr(1000), GID: ptr(2000)}
	must(t, r.WriteFile("/new/dir/f", strings.NewReader("hello"), a))
	if e := lstat(t, r, "/new/dir/f"); e.UID != 1000 || e.GID != 2000 || e.Mode != "0600" || e.SizeBytes != 5 {
		t.Errorf("new file: got %+v", e)
	}
	if e := lstat(t, r, "/new/dir"); e.UID != 1000 || e.Mode != "0755" {
		t.Errorf("new directory: got %+v", e)
	}

	// An existing file keeps its owner and mode, and the write follows the symlink in the root.
	must(t, r.WriteFile("/etc/link", strings.NewReader("b=2\n"), Attrs{}))
	if got := readAll(t, r, "/etc/app/config"); got != "b=2\n" {
		t.Errorf("existing file: got %q", got)
	}
	if e := lstat(t, r, "/etc/app/config"); e.Mode != "0640" || e.UID != 0 {
		t.Errorf("existing file attributes: got %+v", e)
	}
	if err := r.WriteFile("/etc/up", strings.NewReader("x"), Attrs{}); err == nil {
		t.Error("write through a symlink out of the root: want an error")
	}
	if b, _ := os.ReadFile(filepath.Join(root, "../outside")); string(b) != "secret" {
		t.Errorf("file outside the root changed: %q", b)
	}
}

func TestMkdirAndSymlink(t *testing.T) {
	needRoot(t)
	r, _ := testRoot(t)
	must(t, r.Mkdir("/a/b", Attrs{Mode: ptr(uint32(0o700)), UID: ptr(5)}))
	if e := lstat(t, r, "/a/b"); e.Type != "directory" || e.Mode != "0700" || e.UID != 5 || e.GID != 0 {
		t.Errorf("new directory: got %+v", e)
	}
	if e := lstat(t, r, "/a"); e.Mode != "0755" || e.UID != 5 {
		t.Errorf("new parent: got %+v", e)
	}
	must(t, r.Mkdir("/a/b", mode(0o750)))
	if e := lstat(t, r, "/a/b"); e.Mode != "0750" || e.UID != 5 {
		t.Errorf("existing directory: got %+v", e)
	}
	if err := r.Mkdir("/etc/app/config", Attrs{}); !errors.Is(err, unix.EEXIST) {
		t.Errorf("mkdir on a file: got %v, want EEXIST", err)
	}

	must(t, r.Symlink("/a/l", "/etc/app/config", Attrs{UID: ptr(5)}))
	if e := lstat(t, r, "/a/l"); e.Type != "symlink" || e.LinkTarget != "/etc/app/config" || e.UID != 5 {
		t.Errorf("symlink: got %+v", e)
	}
	must(t, r.Symlink("/a/l", "b", Attrs{}))
	if e := lstat(t, r, "/a/l"); e.LinkTarget != "b" {
		t.Errorf("replaced symlink: got %+v", e)
	}
	if err := r.Symlink("/a/b", "x", Attrs{}); !errors.Is(err, unix.EISDIR) {
		t.Errorf("symlink over a directory: got %v, want EISDIR", err)
	}
	if err := r.Symlink("/a/m", "x", mode(0o644)); !errors.Is(err, ErrSymlinkMode) {
		t.Errorf("symlink with a mode: got %v, want ErrSymlinkMode", err)
	}
}

func TestSetAttrs(t *testing.T) {
	needRoot(t)
	r, root := testRoot(t)
	must(t, r.SetAttrs("/etc/app/config", Attrs{UID: ptr(3)}, false))
	if e := lstat(t, r, "/etc/app/config"); e.UID != 3 || e.GID != 0 || e.Mode != "0640" {
		t.Errorf("chown: got %+v", e)
	}
	// A symlink is not followed, also not one out of the root.
	if err := r.SetAttrs("/etc/up", mode(0o600), false); !errors.Is(err, ErrSymlinkMode) {
		t.Errorf("chmod of a symlink: got %v, want ErrSymlinkMode", err)
	}
	must(t, r.SetAttrs("/etc", Attrs{Mode: ptr(uint32(0o700)), GID: ptr(9)}, true))
	for _, name := range []string{"/etc", "/etc/app", "/etc/app/config"} {
		if e := lstat(t, r, name); e.Mode != "0700" || e.GID != 9 {
			t.Errorf("recursive %s: got %+v", name, e)
		}
	}
	if e := lstat(t, r, "/etc/up"); e.Mode != "0777" || e.GID != 9 {
		t.Errorf("recursive symlink: got %+v", e)
	}
	if fi, _ := os.Stat(filepath.Join(root, "../outside")); fi.Mode().Perm() != 0o644 {
		t.Errorf("file outside the root changed: %v", fi.Mode())
	}
}

func TestRemoveAndMove(t *testing.T) {
	r, root := testRoot(t)
	if err := r.Remove("/etc/app", false); !errors.Is(err, unix.ENOTEMPTY) {
		t.Errorf("remove a full directory: got %v, want ENOTEMPTY", err)
	}
	if err := r.Remove("/", true); !errors.Is(err, ErrRoot) {
		t.Errorf("remove the root: got %v, want ErrRoot", err)
	}
	if err := r.Move("/missing", "/new/dir/x"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("move a missing file: got %v, want ErrNotExist", err)
	}
	if err := r.Move("/etc/up", "/"); !errors.Is(err, ErrRoot) {
		t.Errorf("move onto the root: got %v, want ErrRoot", err)
	}
	if _, err := r.Lstat("/new"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("a failed move created directories: %v", err)
	}
	must(t, r.Move("/etc/app/config", "/etc/config"))
	if got := readAll(t, r, "/etc/config"); got != "a=1\n" {
		t.Errorf("moved file: got %q", got)
	}
	if err := r.Move("/etc/up", "/../../escaped"); err != nil {
		t.Errorf("move: %v", err)
	}
	if e := lstat(t, r, "/escaped"); e.Type != "symlink" {
		t.Errorf("move to .. stays in the root: got %+v", e)
	}
	must(t, r.Remove("/escaped", false))
	if _, err := os.Stat(filepath.Join(root, "../outside")); err != nil {
		t.Errorf("removing a symlink removed its target: %v", err)
	}
	must(t, r.Remove("/etc", true))
	if _, err := r.Lstat("/etc"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("recursive remove: got %v", err)
	}
}

func TestMoveCreatesDirectories(t *testing.T) {
	// New directories belong to root of the container.
	needRoot(t)
	r, _ := testRoot(t)
	must(t, r.Move("/etc/app/config", "/moved/config"))
	if got := readAll(t, r, "/moved/config"); got != "a=1\n" {
		t.Errorf("moved file: got %q", got)
	}
	if e := lstat(t, r, "/moved"); e.Type != "directory" || e.Mode != "0755" || e.UID != 0 {
		t.Errorf("created directory: got %+v", e)
	}
}

func TestUnmappedOwner(t *testing.T) {
	r, _ := testRoot(t)
	r.uid = idMap{{inside: 0, outside: 100000, count: 65536}}
	err := r.WriteFile("/f", strings.NewReader(""), Attrs{UID: ptr(70000)})
	if !errors.Is(err, ErrUnmapped) {
		t.Errorf("got %v, want ErrUnmapped", err)
	}
	for _, err := range []error{
		r.WriteFile("/new/f", strings.NewReader(""), Attrs{UID: ptr(70000)}),
		r.WriteFile("/etc/app/config", strings.NewReader(""), Attrs{UID: ptr(70000)}),
		r.Mkdir("/new/d", Attrs{UID: ptr(70000)}),
		r.Symlink("/new/l", "x", Attrs{UID: ptr(70000)}),
	} {
		if !errors.Is(err, ErrUnmapped) {
			t.Errorf("got %v, want ErrUnmapped", err)
		}
	}
	if _, err := r.Lstat("/new"); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("an unmapped owner created directories: %v", err)
	}
	if got := readAll(t, r, "/etc/app/config"); got != "a=1\n" {
		t.Errorf("an unmapped owner truncated the file: got %q", got)
	}
	if got := r.uid.inside(100005); got != 5 {
		t.Errorf("inside: got %d, want 5", got)
	}
	if got := r.uid.inside(5); got != overflowID {
		t.Errorf("inside of unmapped: got %d, want %d", got, overflowID)
	}
}

func TestTarRoundTrip(t *testing.T) {
	needRoot(t)
	r, root := testRoot(t)
	must(t, os.Link(filepath.Join(root, "etc/app/config"), filepath.Join(root, "etc/app/hard")))
	must(t, unix.Mkfifo(filepath.Join(root, "etc/app/fifo"), 0o644))
	mtime := time.Date(2020, 1, 2, 3, 4, 5, 0, time.UTC)
	must(t, os.Chtimes(filepath.Join(root, "etc/app"), mtime, mtime))
	var buf bytes.Buffer
	must(t, r.WriteTar(&buf, "/etc"))
	if got := tarNames(t, buf.Bytes()); got != "app/ app/config app/hard link up" {
		t.Errorf("tar entries: got %q", got)
	}

	must(t, r.ExtractTar("/copy", bytes.NewReader(buf.Bytes()), Attrs{UID: ptr(7), GID: ptr(8)}))
	if got := readAll(t, r, "/copy/link"); got != "a=1\n" {
		t.Errorf("extracted symlink resolves in the root: got %q", got)
	}
	if e := lstat(t, r, "/copy/app/config"); e.Mode != "0640" || e.UID != 7 || e.GID != 8 {
		t.Errorf("extracted file: got %+v", e)
	}
	if e := lstat(t, r, "/copy/link"); e.UID != 7 {
		t.Errorf("extracted symlink: got %+v", e)
	}
	if got := lstat(t, r, "/copy/app").Modified; !got.Equal(mtime) {
		t.Errorf("extracted directory time: got %v, want %v", got, mtime)
	}

	var one bytes.Buffer
	must(t, r.WriteTar(&one, "/etc/app/config"))
	if got := tarNames(t, one.Bytes()); got != "config" {
		t.Errorf("tar of a file: got %q", got)
	}
}

func TestExtractStaysInDirectory(t *testing.T) {
	needRoot(t)
	r, root := testRoot(t)
	for _, entries := range [][]tar.Header{
		{{Name: "../escape", Typeflag: tar.TypeReg, Mode: 0o644}},
		{{Name: "l", Typeflag: tar.TypeSymlink, Linkname: "/etc"}, {Name: "l/escape", Typeflag: tar.TypeReg}},
		{{Name: "dev", Typeflag: tar.TypeChar}},
	} {
		var buf bytes.Buffer
		tw := tar.NewWriter(&buf)
		for _, h := range entries {
			must(t, tw.WriteHeader(&h))
		}
		must(t, tw.Close())
		err := r.ExtractTar("/dst", &buf, Attrs{})
		if entries[0].Name == "../escape" {
			// Cleaned to escape inside the directory.
			must(t, err)
			if _, err := os.Stat(filepath.Join(root, "dst/escape")); err != nil {
				t.Errorf("../escape: %v", err)
			}
			continue
		}
		if err == nil {
			t.Errorf("%s: want an error", entries[len(entries)-1].Name)
		}
	}
	if _, err := os.Stat(filepath.Join(root, "etc/escape")); err == nil {
		t.Error("extracted through a symlink out of the directory")
	}
}

func tarNames(t *testing.T, b []byte) string {
	t.Helper()
	tr := tar.NewReader(bytes.NewReader(b))
	var names []string
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return strings.Join(names, " ")
		}
		must(t, err)
		names = append(names, h.Name)
	}
}
