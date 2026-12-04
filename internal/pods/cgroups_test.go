package pods

import (
	"strings"
	"testing"
)

func TestPodCgroup(t *testing.T) {
	for _, c := range []struct{ file, rel, err string }{
		{
			file: "0::/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/" +
				"kubelet-kubepods-besteffort-pod9dde4df6.slice/cri-containerd-4d5f47b4.scope\n",
			rel: "/kubelet.slice/kubelet-kubepods.slice/kubelet-kubepods-besteffort.slice/" +
				"kubelet-kubepods-besteffort-pod9dde4df6.slice",
		},
		{file: "0::/kubepods/besteffort/pod1234/abcd\n", rel: "/kubepods/besteffort/pod1234"},
		{file: "12:pids:/kubepods/pod1234/abcd\n1:name=systemd:/x\n0::/kubepods/pod1234/abcd\n", rel: "/kubepods/pod1234"},
		{file: "0::/../../kubepods/pod1234/abcd\n", err: "outside"},
		{file: "0::/init.scope\n", err: "not a pod's"},
		{file: "0::/\n", err: "not a pod's"},
		{file: "12:pids:/kubepods/pod1234/abcd\n", err: "no cgroup v2"},
	} {
		rel, err := podCgroup(c.file)
		if c.err != "" {
			if err == nil || !strings.Contains(err.Error(), c.err) {
				t.Errorf("%q: error %v, want %q", c.file, err, c.err)
			}
			continue
		}
		if err != nil || rel != c.rel {
			t.Errorf("%q: %q %v", c.file, rel, err)
		}
	}
}
