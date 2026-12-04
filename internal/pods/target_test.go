package pods

import "testing"

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in, addr string
		port     uint16
		err      bool
	}{
		{"demo/echo", "demo/echo", 0, false},
		{"demo/echo:8080", "demo/echo", 8080, false},
		{"echo", "echo", 0, false},
		{"10.0.0.5", "10.0.0.5", 0, false},
		{"10.0.0.5:80", "10.0.0.5", 80, false},
		{"fd00::5", "fd00::5", 0, false},
		{"[fd00::5]:80", "fd00::5", 80, false},
		{"demo/echo:0", "", 0, true},
		{"demo/echo:x", "", 0, true},
		{"demo/app=x", "", 0, true},
		{"/x", "", 0, true},
	}
	for _, tt := range tests {
		addr, port, err := ParseTarget(tt.in)
		if (err != nil) != tt.err || addr != tt.addr || port != tt.port {
			t.Errorf("ParseTarget(%q) = %q, %d, %v; want %q, %d, err=%v", tt.in, addr, port, err, tt.addr, tt.port, tt.err)
		}
	}
}
