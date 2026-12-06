package api

import (
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestProfileOptions(t *testing.T) {
	o, err := profileOptions(url.Values{})
	if err != nil || o.Duration != 5*time.Second || o.FrequencyHz != 99 || o.Top != 20 {
		t.Errorf("defaults: %+v, %v", o, err)
	}
	o, err = profileOptions(url.Values{"duration_s": {"0.5"}, "frequency_hz": {"999"}, "top": {"3"}, "processes": {"java"}})
	if err != nil || o.Duration != 500*time.Millisecond || o.FrequencyHz != 999 || o.Top != 3 || o.Processes[0] != "java" {
		t.Errorf("set: %+v, %v", o, err)
	}
	for _, bad := range []url.Values{
		{"duration_s": {"0"}}, {"duration_s": {"61"}}, {"duration_s": {"x"}},
		{"frequency_hz": {"0"}}, {"frequency_hz": {"1000"}}, {"top": {"0"}}, {"top": {"2.5"}},
		{"processes": {"["}},
	} {
		if _, err := profileOptions(bad); err == nil {
			t.Errorf("%v: no error", bad)
		}
	}
}

func TestProfileUnavailable(t *testing.T) {
	s := &Server{ProfileError: "perf_event_open: permission denied"}
	w := httptest.NewRecorder()
	s.profile(w, httptest.NewRequest("GET", "/profile", nil))
	if w.Code != 501 || !strings.Contains(w.Body.String(), "permission denied") {
		t.Errorf("got %d %s", w.Code, w.Body)
	}
}
