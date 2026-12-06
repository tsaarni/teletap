package api

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"mime"
	"net/http"
	"net/url"
	"path"
	"strconv"
	"strings"

	"github.com/tsaarni/teletap/internal/files"
	"github.com/tsaarni/teletap/internal/pods"
	"golang.org/x/sys/unix"
)

// filesPath is the route of a container's files, the file in query parameter path. ServeMux
// redirects a URL path with "//" or "..", and clients send no body again.
const filesPath = "/pods/{namespace}/{pod}/containers/{container}/files"

const (
	tarType  = "application/x-tar"
	jsonType = "application/json"
)

// fileRoot opens the root filesystem of the container in the request path, and returns the
// cleaned file path in it.
func (s *Server) fileRoot(w http.ResponseWriter, r *http.Request) (*files.Root, string, bool) {
	file, err := absPath("path", r.URL.Query().Get("path"))
	if err != nil {
		writeErr(w, 400, err)
		return nil, "", false
	}
	ns, name, cname := r.PathValue("namespace"), r.PathValue("pod"), r.PathValue("container")
	all, err := s.Pods.List(r.Context())
	if err != nil {
		writeErr(w, 500, err)
		return nil, "", false
	}
	var pod *pods.Pod
	for _, p := range all {
		if p.Namespace == ns && p.Name == name {
			pod = p
		}
	}
	if pod == nil {
		writeErr(w, 404, fmt.Errorf("pod %s/%s: %w %s", ns, name, pods.ErrNoMatch, s.Pods.Node))
		return nil, "", false
	}
	var c *pods.Container
	var names []string
	for i := range pod.Containers {
		names = append(names, pod.Containers[i].Name)
		if pod.Containers[i].Name == cname {
			c = &pod.Containers[i]
		}
	}
	switch {
	case c == nil:
		writeErr(w, 404, fmt.Errorf("pod %s has no container %q: %v", pod.Ref(), cname, names))
		return nil, "", false
	case c.PID == 0:
		writeErr(w, 409, fmt.Errorf("container %s of pod %s is not running", cname, pod.Ref()))
		return nil, "", false
	}
	root, err := files.Open(c.PID, c.Cgroup)
	switch {
	case errors.Is(err, files.ErrGone):
		writeErr(w, 409, fmt.Errorf("container %s of pod %s is not running: %w", cname, pod.Ref(), err))
		return nil, "", false
	case err != nil:
		writeErr(w, 500, fmt.Errorf("container %s: %w", cname, err))
		return nil, "", false
	}
	return root, file, true
}

func absPath(param, p string) (string, error) {
	if !strings.HasPrefix(p, "/") {
		return "", fmt.Errorf("invalid %s %q: want an absolute path", param, p)
	}
	return path.Clean(p), nil
}

func (s *Server) getFile(w http.ResponseWriter, r *http.Request) {
	root, name, ok := s.fileRoot(w, r)
	if !ok {
		return
	}
	defer root.Close()
	q := r.URL.Query()
	follow := !q.Has("follow")
	if !follow {
		var err error
		if follow, err = boolParam(q, "follow"); err != nil {
			writeErr(w, 400, err)
			return
		}
	}
	accept := mediaTypes(r.Header.Get("Accept"))
	switch {
	case accept[jsonType] && follow:
		e, err := root.List(name)
		writeFileResult(w, e, err)
		return
	case accept[jsonType]:
		e, err := root.Lstat(name)
		writeFileResult(w, e, err)
		return
	case !follow:
		writeErr(w, 400, errors.New("follow=false is for a description: Accept: application/json"))
		return
	}
	raw := accept["application/octet-stream"]
	tarred := accept[tarType] && !raw
	if !tarred && !raw {
		e, err := root.Stat(name)
		if err != nil {
			writeErr(w, fileErrStatus(err), err)
			return
		}
		tarred = e.Type == "directory"
	}
	if tarred {
		tw := &tarResponse{ResponseWriter: w}
		err := root.WriteTar(tw, name)
		switch {
		case err != nil && !tw.sent:
			writeErr(w, fileErrStatus(err), err)
		case err != nil:
			// The status is sent: cut the response so the client sees a broken archive.
			slog.Warn("files: tar", "path", name, "err", err)
			panic(http.ErrAbortHandler)
		}
		return
	}
	f, err := root.OpenFile(name)
	if err != nil {
		writeErr(w, fileErrStatus(err), err)
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	if fi, err := f.Stat(); err == nil && fi.Size() > 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(fi.Size(), 10))
	}
	f.WriteTo(w)
}

// tarResponse sets the tar content type at the first write, so that an error before it can still
// be sent with its status.
type tarResponse struct {
	http.ResponseWriter
	sent bool
}

func (w *tarResponse) Write(b []byte) (int, error) {
	if !w.sent {
		w.Header().Set("Content-Type", tarType)
		w.sent = true
	}
	return w.ResponseWriter.Write(b)
}

// mediaTypes returns the media types of an Accept or Content-Type header, without parameters.
func mediaTypes(header string) map[string]bool {
	out := map[string]bool{}
	for v := range strings.SplitSeq(header, ",") {
		if t, _, err := mime.ParseMediaType(v); err == nil {
			out[t] = true
		}
	}
	return out
}

func (s *Server) putFile(w http.ResponseWriter, r *http.Request) {
	req, err := parsePut(r)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	root, name, ok := s.fileRoot(w, r)
	if !ok {
		return
	}
	defer root.Close()
	switch req.typ {
	case "file":
		err = root.WriteFile(name, r.Body, req.attrs)
	case "symlink":
		err = root.Symlink(name, req.target, req.attrs)
	case "directory":
		err = root.Mkdir(name, req.attrs)
		if err == nil && req.tarred {
			err = root.ExtractTar(name, r.Body, req.attrs)
		}
	}
	if err != nil {
		writeErr(w, fileErrStatus(err), err)
		return
	}
	e, err := root.Lstat(name)
	writeFileResult(w, e, err)
}

// putRequest is what a PUT creates: a file, a directory with an archive to extract if tarred, or
// a symlink to target.
type putRequest struct {
	typ, target string
	tarred      bool
	attrs       files.Attrs
}

func parsePut(r *http.Request) (putRequest, error) {
	q := r.URL.Query()
	req := putRequest{typ: q.Get("type"), target: q.Get("target")}
	req.tarred = mediaTypes(r.Header.Get("Content-Type"))[tarType]
	var ids [2]*int
	for i, p := range []string{"uid", "gid"} {
		if q.Has(p) {
			n, err := strconv.Atoi(q.Get(p))
			if err != nil {
				return req, fmt.Errorf("invalid %s %q", p, q.Get(p))
			}
			ids[i] = &n
		}
	}
	var err error
	if req.attrs, err = attrs(q.Get("mode"), ids[0], ids[1]); err != nil {
		return req, err
	}
	if req.typ == "" {
		switch {
		case req.tarred:
			req.typ = "directory"
		case q.Has("target"):
			req.typ = "symlink"
		default:
			req.typ = "file"
		}
	}
	switch {
	case req.typ != "file" && req.typ != "directory" && req.typ != "symlink":
		return req, fmt.Errorf("invalid type %q: want file, directory or symlink", req.typ)
	case req.tarred && req.typ != "directory":
		return req, fmt.Errorf("a tar archive is extracted into a directory, not a %s", req.typ)
	case req.typ != "file" && !req.tarred && r.ContentLength != 0:
		return req, fmt.Errorf("a %s takes no body, a directory only a tar archive", req.typ)
	case (req.typ == "symlink") != q.Has("target"):
		return req, errors.New("target is for a symlink, and a symlink needs it")
	}
	return req, nil
}

// filePatch is the body of PATCH: mode in octal, owner IDs and a path to move to. Fields left out
// are not changed.
type filePatch struct {
	Mode string `json:"mode"`
	UID  *int   `json:"uid"`
	GID  *int   `json:"gid"`
	Path string `json:"path"`
}

// patchFile moves the file first, then sets the attributes at the new path. The two are not
// atomic: a failed chmod leaves the file moved.
func (s *Server) patchFile(w http.ResponseWriter, r *http.Request) {
	recursive, err := boolParam(r.URL.Query(), "recursive")
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	var body filePatch
	if !decode(w, r, &body) {
		return
	}
	a, err := attrs(body.Mode, body.UID, body.GID)
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	changeAttrs := a != (files.Attrs{})
	var to string
	if body.Path != "" {
		if to, err = absPath("path", body.Path); err != nil {
			writeErr(w, 400, err)
			return
		}
	}
	switch {
	case !changeAttrs && to == "":
		writeErr(w, 400, errors.New("nothing to change: give mode, uid, gid or path"))
		return
	case recursive && !changeAttrs:
		writeErr(w, 400, errors.New("recursive is for mode, uid and gid"))
		return
	}
	root, name, ok := s.fileRoot(w, r)
	if !ok {
		return
	}
	defer root.Close()
	if to != "" {
		if err := root.Move(name, to); err != nil {
			writeErr(w, fileErrStatus(err), err)
			return
		}
		name = to
	}
	if changeAttrs {
		if err := root.SetAttrs(name, a, recursive); err != nil {
			writeErr(w, fileErrStatus(err), err)
			return
		}
	}
	e, err := root.Lstat(name)
	writeFileResult(w, e, err)
}

func (s *Server) deleteFile(w http.ResponseWriter, r *http.Request) {
	recursive, err := boolParam(r.URL.Query(), "recursive")
	if err != nil {
		writeErr(w, 400, err)
		return
	}
	root, name, ok := s.fileRoot(w, r)
	if !ok {
		return
	}
	defer root.Close()
	e, err := root.Lstat(name)
	if err == nil {
		err = root.Remove(name, recursive)
	}
	writeFileResult(w, e, err)
}

func writeFileResult(w http.ResponseWriter, e files.Entry, err error) {
	if err != nil {
		writeErr(w, fileErrStatus(err), err)
		return
	}
	writeJSON(w, 200, e)
}

// attrs checks a mode in octal, empty if not given, and owner IDs.
func attrs(mode string, uid, gid *int) (files.Attrs, error) {
	a := files.Attrs{UID: uid, GID: gid}
	if mode != "" {
		m, err := strconv.ParseUint(mode, 8, 32)
		if err != nil || m > 0o7777 {
			return a, fmt.Errorf("invalid mode %q: want octal, such as 0644", mode)
		}
		mode := uint32(m)
		a.Mode = &mode
	}
	for _, id := range []*int{uid, gid} {
		if id != nil && (*id < 0 || *id > 1<<32-2) {
			return a, fmt.Errorf("invalid owner ID %d", *id)
		}
	}
	return a, nil
}

func boolParam(q url.Values, name string) (bool, error) {
	v := q.Get(name)
	if v == "" {
		return false, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("invalid %s %q: want true or false", name, v)
	}
	return b, nil
}

// fileErrStatus is 404 for a missing file, 409 for a file in the way or a directory not empty, 400
// for a request the container's filesystem refuses, and 500 otherwise.
func fileErrStatus(err error) int {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return 404
	case errors.Is(err, fs.ErrExist), errors.Is(err, unix.ENOTEMPTY), errors.Is(err, unix.EISDIR),
		errors.Is(err, unix.ENOTDIR), errors.Is(err, unix.EBUSY):
		return 409
	case errors.Is(err, files.ErrNotRegular), errors.Is(err, files.ErrUnsupportedEntry),
		errors.Is(err, files.ErrUnmapped), errors.Is(err, files.ErrSymlinkMode), errors.Is(err, files.ErrRoot),
		errors.Is(err, fs.ErrPermission), errors.Is(err, unix.EROFS), errors.Is(err, unix.EXDEV),
		errors.Is(err, unix.ELOOP), errors.Is(err, unix.ENOSPC), errors.Is(err, unix.EDQUOT),
		errors.Is(err, unix.EINVAL), errors.Is(err, unix.ENAMETOOLONG):
		return 400
	}
	return 500
}
