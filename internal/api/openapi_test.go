package api

import (
	"fmt"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"
)

// TestOpenAPI checks that openapi.yaml parses, that its references resolve,
// and that it describes exactly the routes the server has.
func TestOpenAPI(t *testing.T) {
	var doc map[string]any
	if err := yaml.Unmarshal(openapi, &doc); err != nil {
		t.Fatalf("openapi.yaml: %v", err)
	}

	var refs []string
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			if r, ok := v["$ref"].(string); ok {
				refs = append(refs, r)
			}
			for _, x := range v {
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(doc)
	for _, r := range refs {
		var cur any = doc
		for _, part := range strings.Split(strings.TrimPrefix(r, "#/"), "/") {
			m, ok := cur.(map[string]any)
			if !ok || m[part] == nil {
				t.Errorf("unresolved $ref %s", r)
				break
			}
			cur = m[part]
		}
	}

	var described []string
	paths, _ := doc["paths"].(map[string]any)
	for path, ops := range paths {
		for method := range ops.(map[string]any) {
			if method == "parameters" {
				continue
			}
			if path == "/" {
				path = "/{$}"
			}
			described = append(described, fmt.Sprintf("%s %s", strings.ToUpper(method), path))
		}
	}
	var served []string
	for pattern := range (&Server{}).routes() {
		served = append(served, pattern)
	}
	sort.Strings(described)
	sort.Strings(served)
	if strings.Join(described, "\n") != strings.Join(served, "\n") {
		t.Errorf("openapi.yaml paths differ from routes:\ndescribed:\n  %s\nserved:\n  %s",
			strings.Join(described, "\n  "), strings.Join(served, "\n  "))
	}
}
