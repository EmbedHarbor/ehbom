package cli

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"slices"
	"strings"
	"testing"

	c "github.com/embedharbor/ehbom/pkg/contract"
	"github.com/embedharbor/ehbom/pkg/engine"
)

func TestPickerCRAProduct(t *testing.T) {
	raw := read(t, "../../testdata/author.json")
	for _, profile := range []string{"all", "cra", "cisa", "bsi", "format"} {
		scope, err := c.Selection([]string{profile}, false, false)
		if err != nil {
			t.Fatal(err)
		}
		r, err := engine.Validate(t.Context(), raw, scope)
		if err != nil {
			t.Fatal(err)
		}
		items := pickCandidates(raw, r)
		last := len(items) - 1
		want := profile == "all" || profile == "cra"
		if (last >= 0 && items[last].method == "DECLARE_CRA_PRODUCT") != want {
			t.Fatalf("unexpected CRA product eligibility for %s", profile)
		}
		if profile != "all" {
			continue
		}
		if len(items) != 13 || items[last].ref != nil || items[last].path != "/metadata/component" {
			t.Fatal("expected the new product choice at the end, without binding an existing component")
		}
		answers := "13\napplication\ndemo-app\n1.0.0\napp\npkg:generic/demo-app@1.0.0\nSample Labs\nproduct@example.invalid\nMIT\nApache-2.0\nsample\nincomplete\ny\ny\n"
		in := bufio.NewReader(strings.NewReader(answers))
		var out bytes.Buffer
		facts, err := pickManyFacts(t.Context(), in, &out, raw, r)
		if err != nil || len(facts) != 1 || !strings.Contains(out.String(), "[13] CRA-003 + CRA-005") || !strings.Contains(out.String(), `"sample"  sample@1.0.0`) {
			t.Fatal(err, out.String())
		}
		var fact c.Object
		if c.Decode(facts[0], &fact) != nil {
			t.Fatal("could not decode product facts")
		}
		value := obj(fact["value"])
		if value["declaredLicense"] != "MIT" || value["license"] != "Apache-2.0" {
			t.Fatal("declared and concluded licenses must come from separate answers")
		}
		if value["confirmedComplete"] != true || value["coverage"] != "incomplete" || !slices.Equal(list(value["dependsOn"]), []any{"sample"}) {
			t.Fatal("direct dependency confirmation and overall coverage must be independent")
		}
		if line, e := in.ReadString('\n'); e != nil || line != "y\n" {
			t.Fatal("product step consumed final approval")
		}
	}
}

func TestPickerProductReferences(t *testing.T) {
	doc := c.Object{
		"metadata": c.Object{"tools": c.Object{"components": []any{c.Object{"bom-ref": "duplicate"}, c.Object{"bom-ref": "tool"}}}},
		"components": []any{
			c.Object{"bom-ref": "a", "name": "bad\x1bname", "components": []any{c.Object{"bom-ref": "b", "name": "nested"}}},
			c.Object{"bom-ref": "duplicate"}, c.Object{"bom-ref": "urn:cdx:other"},
			c.Object{"bom-ref": "x,y"}, c.Object{"bom-ref": "a,b"},
		},
	}
	var out bytes.Buffer
	refs, err := pickProductRefs(doc, &out)
	if err != nil || len(refs) != 4 || strings.ContainsAny(out.String(), "\x1b") || !strings.Contains(out.String(), "nested") {
		t.Fatal(err, out.String())
	}
	for _, term := range []string{"tool", "duplicate", "urn:cdx:other", "a,a", "a,b", "unknown", "b,", "[", "[null]"} {
		if _, ok := pickDirectRefs(term, refs); ok {
			t.Fatalf("accepted ambiguous or invalid target %q", term)
		}
	}
	for term, want := range map[string][]string{"[]": {}, "b, a": {"b", "a"}, `["a","x,y"]`: {"a", "x,y"}} {
		if got, ok := pickDirectRefs(term, refs); !ok || got == nil || !slices.Equal(got, want) {
			t.Fatalf("unexpected direct targets for %q", term)
		}
	}
}

func TestPickerProductCancellation(t *testing.T) {
	step := pickChoice{method: "DECLARE_CRA_PRODUCT"}
	answers := []string{"application", "demo-app", "1.0.0", "app", "pkg:generic/demo-app@1.0.0", "Sample Labs", "product@example.invalid", "MIT", "MIT", "[]", "complete", "y"}
	for i := range answers {
		lines := slices.Clone(answers)
		lines[i] = ""
		in := bufio.NewReader(strings.NewReader(strings.Join(lines, "\n") + "\n"))
		if value, err := step.value(in, io.Discard); err != nil || value != nil {
			t.Fatalf("blank answer %d became an assertion", i)
		}
	}
}

func TestPickerProductReferenceLimit(t *testing.T) {
	var components []any
	add := func(i int) {
		ref := fmt.Sprintf("lib-%02d", i)
		components = append(components, c.Object{"bom-ref": ref, "name": ref})
	}
	for i := 1; i <= 16; i++ {
		add(i)
	}

	var out bytes.Buffer
	refs, err := pickProductRefs(c.Object{"components": components}, &out)
	if err != nil || len(refs) != 16 || !strings.Contains(out.String(), "lib-16") || strings.Contains(out.String(), "more.") {
		t.Fatal(err, out.String())
	}

	add(17)
	out.Reset()
	refs, err = pickProductRefs(c.Object{"components": components}, &out)
	shown := strings.Count(out.String(), "\n  \"")
	if err != nil || len(refs) != 17 || shown != 16 || !strings.Contains(out.String(), "1 more.") || strings.Contains(out.String(), "lib-17") {
		t.Fatal(err, out.String())
	}

	if got, ok := pickDirectRefs("lib-17", refs); !ok || !slices.Equal(got, []string{"lib-17"}) {
		t.Fatal("rejected a valid reference that was left off the screen")
	}
}
