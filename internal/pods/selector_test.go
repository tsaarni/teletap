package pods

import (
	"context"
	"slices"
	"testing"
)

func TestParseSelector(t *testing.T) {
	tests := []struct {
		in, ns, name, labels, net string
	}{
		{in: "shop", ns: "shop", labels: ""},
		{in: "shop/api", ns: "shop", name: "api"},
		{in: "shop/web.v1", ns: "shop", name: "web.v1"},
		{in: "shop/app=web,tier=x", ns: "shop", labels: "app=web,tier=x"},
		{in: "shop/app.kubernetes.io/name=web", ns: "shop", labels: "app.kubernetes.io/name=web"},
		{in: "shop/app!=web", ns: "shop", labels: "app!=web"},
		{in: "shop/tier in (a,b)", ns: "shop", labels: "tier in (a,b)"},
		{in: "shop/!canary", ns: "shop", labels: "!canary"},
		{in: "*/app=web", labels: "app=web"},
		{in: "10.0.0.5", net: "10.0.0.5/32"},
		{in: "10.0.0.0/16", net: "10.0.0.0/16"},
		{in: "fd00::/64", net: "fd00::/64"},
	}
	for _, tt := range tests {
		sel, err := ParseSelector(tt.in)
		if err != nil {
			t.Errorf("ParseSelector(%q): %v", tt.in, err)
			continue
		}
		var lbls, nw string
		if sel.Labels != nil {
			lbls = sel.Labels.String()
		}
		if sel.Net != nil {
			nw = sel.Net.String()
		}
		isLabels := tt.name == "" && tt.net == ""
		if sel.Namespace != tt.ns || sel.Name != tt.name || lbls != tt.labels || nw != tt.net ||
			(sel.Labels != nil) != isLabels {
			t.Errorf("ParseSelector(%q) = ns %q, name %q, labels %q, net %q", tt.in, sel.Namespace,
				sel.Name, lbls, nw)
		}
	}
}

func TestParseSelectorInvalid(t *testing.T) {
	for _, in := range []string{"", "app=web", "Shop", "*", "*/api", "shop/", "/api", "shop/a b"} {
		if _, err := ParseSelector(in); err == nil {
			t.Errorf("ParseSelector(%q): no error", in)
		}
	}
}

func TestLocal(t *testing.T) {
	ps := []*Pod{
		{Namespace: "shop", Name: "web-1", Labels: map[string]string{"app": "web", "tier": "a"}},
		{Namespace: "shop", Name: "web-2", Labels: map[string]string{"app": "web", "tier": "b"}},
		{Namespace: "shop", Name: "db-1", Labels: map[string]string{"app": "db"}},
		{Namespace: "other", Name: "web-1", Labels: map[string]string{"app": "web"}},
	}
	r := &Resolver{}
	tests := []struct {
		sels []string
		want []string
	}{
		{[]string{"shop"}, []string{"shop/db-1", "shop/web-1", "shop/web-2"}},
		{[]string{"shop/web-1"}, []string{"shop/web-1"}},
		{[]string{"shop/app=web"}, []string{"shop/web-1", "shop/web-2"}},
		{[]string{"shop/app=web,tier!=a"}, []string{"shop/web-2"}},
		{[]string{"shop/app in (db,web),!tier"}, []string{"shop/db-1"}},
		{[]string{"*/app=web"}, []string{"other/web-1", "shop/web-1", "shop/web-2"}},
		{[]string{"shop/app=none"}, nil},
		{[]string{"missing"}, nil},
	}
	for _, tt := range tests {
		sels, err := ParseSelectors(tt.sels)
		if err != nil {
			t.Fatal(err)
		}
		got, err := r.Local(context.Background(), sels, ps)
		if err != nil {
			t.Errorf("Local(%v): %v", tt.sels, err)
			continue
		}
		var refs []string
		for _, p := range got {
			refs = append(refs, p.Ref())
		}
		if !slices.Equal(refs, tt.want) {
			t.Errorf("Local(%v) = %v, want %v", tt.sels, refs, tt.want)
		}
	}
}
