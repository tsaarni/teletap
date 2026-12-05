package inspect

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// luaPatterns returns the patterns of the :match calls in the Wireshark plugin, as Go regular expressions.
func luaPatterns(t *testing.T) []*regexp.Regexp {
	src, err := os.ReadFile("../../skill/wireshark/teletap.lua")
	if err != nil {
		t.Fatal(err)
	}
	var out []*regexp.Regexp
	for _, m := range regexp.MustCompile(`:match\("([^"]+)"\)`).FindAllStringSubmatch(string(src), -1) {
		out = append(out, regexp.MustCompile(luaToRegexp(t, m[1])))
	}
	return out
}

// luaToRegexp translates the Lua pattern features the plugin uses: anchors, ., +, *, captures, %d, %u and %-escapes.
func luaToRegexp(t *testing.T, p string) string {
	var b strings.Builder
	inSet := false
	for i := 0; i < len(p); i++ {
		c := p[i]
		switch {
		case c == '%' && i+1 < len(p):
			i++
			switch e := p[i]; {
			case e == 'd' && inSet:
				b.WriteString("0-9")
			case e == 'u' && inSet:
				b.WriteString("A-Z")
			case e == 'd':
				b.WriteString(`\d`)
			case e == 'u':
				b.WriteString("[A-Z]")
			default:
				b.WriteString(regexp.QuoteMeta(string(e)))
			}
		case c == '-' && !inSet:
			t.Fatalf("lazy - in Lua pattern %q is not translated", p)
		default:
			inSet = c == '[' || inSet && c != ']'
			b.WriteByte(c)
		}
	}
	return b.String()
}

// match returns the captures of the first plugin pattern containing key that matches s.
func match(t *testing.T, pats []*regexp.Regexp, key, s string) []string {
	t.Helper()
	for _, re := range pats {
		if strings.Contains(re.String(), key) {
			if m := re.FindStringSubmatch(s); m != nil {
				return m[1:]
			}
		}
	}
	t.Errorf("no plugin pattern with %q matches %q", key, s)
	return nil
}

func TestLuaCommentPatterns(t *testing.T) {
	pats := luaPatterns(t)
	nat := &fakeNAT{entries: map[string]string{
		"6 10.244.1.10:40000 10.96.0.20:80": "10.244.1.7:8080 10.244.0.1:50000",
	}}
	cs, _ := testNAT(nat).Flow(Flow{Proto: 6, Src: ap(podIP + ":40000"), Dst: ap(clusterIP + ":80"), Out: true})
	if len(cs) != 2 {
		t.Fatalf("NAT comments %q", cs)
	}
	if got := match(t, pats, "Service DNAT", cs[0]); strings.Join(got, "|") != "echo.demo.svc:80 -> echo-x.demo.pod 10.244.1.7:8080" {
		t.Errorf("DNAT %q", got)
	}
	if got := match(t, pats, "SNAT", cs[1]); strings.Join(got, "|") != "10.244.0.1:50000" {
		t.Errorf("SNAT %q", got)
	}

	for _, tc := range []struct {
		p          Process
		owner, ctr string
	}{
		{Process{PID: 123, Comm: "curl", Container: "app"}, "curl|123| (container app)", "app"},
		{Process{PID: 7, Comm: "my app"}, "my app|7|", ""},
	} {
		got := match(t, pats, "socket owner", tc.p.String())
		if strings.Join(got, "|") != tc.owner {
			t.Errorf("%+v: owner %q", tc.p, got)
		}
		if tc.ctr != "" && len(got) == 3 {
			if c := match(t, pats, "container", got[2]); strings.Join(c, "|") != tc.ctr {
				t.Errorf("%+v: container %q", tc.p, c)
			}
		}
	}
}

func TestLuaJournalFields(t *testing.T) {
	src, err := os.ReadFile("../../skill/wireshark/teletap.lua")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range append([]string{"MESSAGE"}, journalFields...) {
		if !strings.Contains(string(src), `"`+strings.TrimPrefix(f, "TELETAP_")+`"`) {
			t.Errorf("skill/wireshark/teletap.lua has no field %s", f)
		}
	}
}
