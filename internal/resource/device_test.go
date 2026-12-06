package resource

import (
	"os"
	"path/filepath"
	"slices"
	"testing"
)

func TestParseMountinfo(t *testing.T) {
	in := `1060 994 0:66 / / rw,relatime master:1 - overlay overlay rw,lowerdir=/l1:/l2,upperdir=/var/lib/containerd/snap/9/fs,workdir=/var/lib/containerd/snap/9/work
1070 1060 253:16 /var/lib/kubelet/pods/u/volumes/data /var/lib/my\040data rw,relatime - ext4 /dev/vdb rw
1080 1060 0:70 / /dev/shm rw - tmpfs shm rw,size=65536k
bad line
`
	got := parseMountinfo(in)
	want := []mount{
		{dev: "0:66", point: "/", fstype: "overlay", superOpts: "rw,lowerdir=/l1:/l2,upperdir=/var/lib/containerd/snap/9/fs,workdir=/var/lib/containerd/snap/9/work"},
		{dev: "253:16", point: "/var/lib/my data", fstype: "ext4", superOpts: "rw"},
		{dev: "0:70", point: "/dev/shm", fstype: "tmpfs", superOpts: "rw,size=65536k"},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("got %+v", got)
	}
	if up := got[0].upperdir(); up != "/var/lib/containerd/snap/9/fs" {
		t.Errorf("upperdir %q", up)
	}
	if up := got[2].upperdir(); up != "" {
		t.Errorf("tmpfs upperdir %q", up)
	}
}

func TestWholeDisk(t *testing.T) {
	root := t.TempDir()
	sysDevBlock = filepath.Join(root, "dev", "block")
	t.Cleanup(func() { sysDevBlock = "/sys/dev/block" })
	disk := filepath.Join(root, "devices", "vda")
	part := filepath.Join(disk, "vda1")
	for _, f := range []struct{ path, data string }{
		{filepath.Join(disk, "dev"), "253:0\n"},
		{filepath.Join(part, "dev"), "253:1\n"},
		{filepath.Join(part, "partition"), "1\n"},
	} {
		if err := os.MkdirAll(filepath.Dir(f.path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(f.path, []byte(f.data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(sysDevBlock, 0o755); err != nil {
		t.Fatal(err)
	}
	for dev, target := range map[string]string{"253:0": disk, "253:1": part} {
		if err := os.Symlink(target, filepath.Join(sysDevBlock, dev)); err != nil {
			t.Fatal(err)
		}
	}
	for dev, want := range map[string]string{"253:0": "253:0", "253:1": "253:0"} {
		if got, err := wholeDisk(dev); err != nil || got != want {
			t.Errorf("wholeDisk(%s) = %q, %v, want %q", dev, got, err, want)
		}
	}
	if _, err := wholeDisk("7:9"); err == nil {
		t.Error("wholeDisk of a missing device: no error")
	}
}
