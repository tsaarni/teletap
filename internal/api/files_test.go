package api

import (
	"fmt"
	"io/fs"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/tsaarni/teletap/internal/files"
	"golang.org/x/sys/unix"
)

func TestParsePut(t *testing.T) {
	tests := []struct {
		query, ctype, body string
		want               string // type of the request, or "error"
	}{
		{"", "", "data", "file"},
		{"target=x", "", "", "symlink"},
		{"", tarType, "tar", "directory"},
		{"type=directory", "", "", "directory"},
		{"type=directory", "", "data", "error"},
		{"type=symlink&target=x", "", "data", "error"},
		{"type=symlink", "", "", "error"},
		{"type=file&target=x", "", "", "error"},
		{"type=file", tarType, "tar", "error"},
		{"type=fifo", "", "", "error"},
		{"mode=0999", "", "", "error"},
		{"mode=17777", "", "", "error"},
		{"uid=-1", "", "", "error"},
		{"uid=x", "", "", "error"},
	}
	for _, tt := range tests {
		r := httptest.NewRequest("PUT", "/files?path=/f&"+tt.query, strings.NewReader(tt.body))
		if tt.ctype != "" {
			r.Header.Set("Content-Type", tt.ctype)
		}
		req, err := parsePut(r)
		got := req.typ
		if err != nil {
			got = "error"
		}
		if got != tt.want {
			t.Errorf("%q with body %q: got %s (%v), want %s", tt.query, tt.body, got, err, tt.want)
		}
	}
}

func TestParsePutChunkedBody(t *testing.T) {
	r := httptest.NewRequest("PUT", "/files?path=/d&type=directory", strings.NewReader("data"))
	r.ContentLength = -1
	if _, err := parsePut(r); err == nil {
		t.Error("a directory with a chunked body: got no error")
	}
}

func TestParsePutAttrs(t *testing.T) {
	r := httptest.NewRequest("PUT", "/files?path=/f&mode=4755&uid=1000&gid=0", nil)
	req, err := parsePut(r)
	if err != nil {
		t.Fatal(err)
	}
	a := req.attrs
	if a.Mode == nil || *a.Mode != 0o4755 || a.UID == nil || *a.UID != 1000 || a.GID == nil || *a.GID != 0 {
		t.Errorf("got %+v", a)
	}
}

func TestFileErrStatus(t *testing.T) {
	wrap := func(err error) error { return fmt.Errorf("x: %w", &fs.PathError{Op: "op", Path: "/f", Err: err}) }
	tests := []struct {
		err  error
		want int
	}{
		{wrap(unix.ENOENT), 404},
		{wrap(unix.EEXIST), 409},
		{wrap(unix.ENOTEMPTY), 409},
		{wrap(unix.EROFS), 400},
		{wrap(unix.EACCES), 400},
		{wrap(files.ErrNotRegular), 400},
		{wrap(files.ErrUnmapped), 400},
		{wrap(files.ErrRoot), 400},
		{wrap(unix.EIO), 500},
	}
	for _, tt := range tests {
		if got := fileErrStatus(tt.err); got != tt.want {
			t.Errorf("%v: got %d, want %d", tt.err, got, tt.want)
		}
	}
}

func TestTarResponse(t *testing.T) {
	rec := httptest.NewRecorder()
	w := &tarResponse{ResponseWriter: rec}
	if w.sent || rec.Header().Get("Content-Type") != "" {
		t.Fatal("content type set before a write")
	}
	w.Write([]byte("x"))
	if !w.sent || rec.Header().Get("Content-Type") != tarType {
		t.Errorf("after a write: sent %v, content type %q", w.sent, rec.Header().Get("Content-Type"))
	}
}
