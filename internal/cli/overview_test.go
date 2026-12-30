package cli

import (
	"bytes"
	"strings"
	"testing"

	c "github.com/embedharbor/ehbom/pkg/contract"
	"github.com/embedharbor/ehbom/pkg/engine"
)

func reviewText(t *testing.T, data []byte, profiles ...string) string {
	t.Helper()
	scope, err := c.Selection(profiles, false, false)
	if err != nil {
		t.Fatal(err)
	}
	r, err := engine.Inspect(t.Context(), data, scope)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := overview(&buf, data, r); err != nil {
		t.Fatal(err)
	}
	if err := terminal(&buf, r); err != nil {
		t.Fatal(err)
	}
	return buf.String()
}

func TestOverviewFixtures(t *testing.T) {
	for _, tc := range []struct {
		filename string
		want     []string
	}{
		{"author", []string{"CycloneDX 1.6 JSON", "Revision 1", "Authors Not declared", "Suppliers Not declared", "Example Writer", "Components 1 sample@1.0.0", "Dependencies Not declared", "Coverage:", "NOT_APPLICABLE", "--profile all"}},
		{"spdx-valid", []string{"SPDX 2.3 JSON", "Authors Synthetic Lab", "Components 1 training-codec@2.4.1", "Dependencies Not declared"}},
		{"spdx3", []string{"SPDX 3.0.1 JSON-LD", "Authors Example Author", "Components 1 demo@1.0"}},
		{"cra", []string{"Components 2 app, real", "Dependencies 1 declared link"}},
		{"bom", []string{"SCHEMA_VALIDATION", "/components/0/name", "Required property", "Supply the missing field"}},
	} {
		t.Run(tc.filename, func(t *testing.T) {
			out := reviewText(t, read(t, "../../testdata/"+tc.filename+".json"))
			compact := strings.Join(strings.Fields(out), " ")
			for _, part := range tc.want {
				if !strings.Contains(compact, part) {
					t.Errorf("missing %q in %s", part, out)
				}
			}
		})
	}
}

func TestOverviewDependencyLists(t *testing.T) {
	const doc = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,
		"components":[{"type":"application","name":"app","bom-ref":"app"}],
		"dependencies":[`
	for _, tc := range []struct {
		name, entry, want string
	}{
		{"omitted", `{"ref":"app"}`, "Dependencies Not declared"},
		{"empty", `{"ref":"app","dependsOn":[]}`, "Dependencies 0 declared links"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := reviewText(t, []byte(doc+tc.entry+`]}`))
			if !strings.Contains(strings.Join(strings.Fields(out), " "), tc.want) {
				t.Errorf("missing %q in %s", tc.want, out)
			}
		})
	}
}

func TestFindingsIncludeEvidenceAndNextSteps(t *testing.T) {
	out := reviewText(t, read(t, "../../testdata/author.json"), "all")
	for _, part := range []string{"FAILED  1.3  SBOM author", "missing or invalid declaration", "/metadata/authors", "Record the person or organization", "/components/0/manufacturer", "Declare the component creator", "CRA-003  Product identification", "Declare the product subject", "NOT_ASSESSED (10)"} {
		if !strings.Contains(out, part) {
			t.Errorf("missing %q in %s", part, out)
		}
	}
}

func TestOverviewEmptyAndUntrusted(t *testing.T) {
	data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"authors":[{"name":"Zoë Hill\u001b[2J\n\u202e","email":"hidden@example.invalid"}],"supplier":{"name":"Acme"}},"components":[],"dependencies":[]}`)
	out := reviewText(t, data)
	if strings.ContainsAny(out, "\x1b\u202e") || strings.Contains(out, "hidden@") || !strings.Contains(out, `Zoë Hill\x1b[2J\n\u202e`) {
		t.Errorf("unsafe terminal value %s", out)
	}
	for _, part := range []string{"Components 0", "Dependencies 0", "Suppliers Acme"} {
		if !strings.Contains(strings.Join(strings.Fields(out), " "), part) {
			t.Fatalf("missing %q in %s", part, out)
		}
	}
	for _, doc := range []string{`{"bomFormat":"CycloneDX","specVersion":"9.0","metadata":{"authors":[{"name":"private"}]}}`, `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"private":`} {
		out = reviewText(t, []byte(doc))
		if !strings.Contains(out, "Not assessed") || strings.Contains(out, "private") || strings.Contains(out, "Components") {
			t.Fatalf("unexpected inferred inventory %s", out)
		}
	}
	long := strings.Repeat("X", 3000)
	out = reviewText(t, bytes.Replace(data, []byte("Acme"), []byte(long), 1))
	if strings.Contains(out, long[:100]) {
		t.Fatal("unbounded name")
	}
}

func TestOverviewRelationshipScope(t *testing.T) {
	var spdx inventory
	spdx.spdx2(c.Object{
		"relationships": []any{
			c.Object{"relationshipType": "DESCRIBES", "relatedSpdxElement": "p"},
			c.Object{"relationshipType": "DEPENDS_ON", "relatedSpdxElement": "NOASSERTION"},
			c.Object{"relationshipType": "DYNAMIC_LINK", "relatedSpdxElement": "a"},
			c.Object{"relationshipType": "DEV_DEPENDENCY_OF", "spdxElementId": "b"},
		},
		"packages": []any{c.Object{"name": "example", "supplier": "Organization: Acme (hidden@example.invalid)"}},
	})
	if spdx.suppliers.String() != "Acme" || spdx.edgeCount != 2 || !spdx.dependenciesUnknown {
		t.Fatalf("unexpected SPDX inventory %+v", spdx)
	}
	var graph inventory
	graph.spdx3(c.Object{"@graph": []any{
		c.Object{"type": "software_Package", "suppliedBy": "org"},
		c.Object{"type": "Organization", "name": "Acme", "spdxId": "org"},
		c.Object{"type": "Relationship", "relationshipType": "dependsOn", "to": []any{"NoneElement"}},
		c.Object{"type": "LifecycleScopedRelationship", "relationshipType": "hasOptionalDependency", "to": []any{"a", "b", "NoAssertionElement"}},
	}})
	if graph.suppliers.String() != "Acme" || graph.edgeCount != 2 || graph.componentCount != 1 || !graph.dependenciesUnknown {
		t.Fatalf("unexpected JSON-LD inventory %+v", graph)
	}
}

func TestOverviewNestedComponents(t *testing.T) {
	data := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"name":"app","type":"application","components":[{"type":"library","name":"a"}]}},"components":[{"type":"library","name":"b","components":[{"type":"library","name":"c"}]}]}`)
	out := reviewText(t, data)
	if !strings.Contains(strings.Join(strings.Fields(out), " "), "Components 4 app, a, b, …") {
		t.Fatal(out)
	}
}

func TestOverviewRepeatedComponentNames(t *testing.T) {
	const doc = `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
		{"type":"library","name":"one"},
		{"type":"library","name":"two"},
		{"type":"library","name":"three"},
		{"type":"library","name":"one"}`
	for _, tc := range []struct {
		name, extra, want string
	}{
		{"three distinct names", "", "Components 4 one, two, three"},
		{"four distinct names", `,{"type":"library","name":"four"}`, "Components 5 one, two, three, …"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			out := reviewText(t, []byte(doc+tc.extra+`]}`))
			for _, line := range strings.Split(out, "\n") {
				line = strings.Join(strings.Fields(line), " ")
				if strings.HasPrefix(line, "Components ") {
					if line != tc.want {
						t.Fatalf("component line = %q, want %q", line, tc.want)
					}
					return
				}
			}
			t.Fatal("missing component line")
		})
	}
}

func TestHumanOverviewAndPrivateSummary(t *testing.T) {
	src := read(t, "../../testdata/author.json")
	for _, tc := range []struct {
		args   []string
		exit   int
		want   string
		hidden []string
	}{
		{[]string{"inspect", "-"}, 0, "sample@1.0.0", []string{"ALLOW", "BLOCK"}},
		{[]string{"validate", "-", "--profile", "all"}, 1, "Record the person or organization", []string{"SBOM overview"}},
		{[]string{"inspect", "-", "--profile", "all", "--json"}, 0, `"kind": "summary"`, []string{"SBOM overview", "sample", "Example Writer", "/metadata", "SBOM author"}},
		{[]string{"validate", "-", "--profile", "all", "--json"}, 1, `"kind": "summary"`, []string{"Record the person", "sample", "Example Writer", "/metadata"}},
	} {
		var out, stderr bytes.Buffer
		exit := Run(t.Context(), tc.args, bytes.NewReader(src), &out, &stderr)
		if exit != tc.exit || stderr.Len() != 0 || !strings.Contains(out.String(), tc.want) {
			t.Fatalf("%v exit %d, stderr %s, stdout %s", tc.args, exit, stderr.String(), out.String())
		}
		for _, bad := range tc.hidden {
			if strings.Contains(out.String(), bad) {
				t.Fatalf("%v revealed %q", tc.args, bad)
			}
		}
	}
}
