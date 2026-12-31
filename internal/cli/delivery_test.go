package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestDeliveryCommands(t *testing.T) {
	dir := t.TempDir()
	original, next, baseline := filepath.Join(dir, "a.json"), filepath.Join(dir, "b.json"), filepath.Join(dir, "review.json")
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"metadata":{"component":{"type":"firmware","name":"Device","version":"1","bom-ref":"root"}},"components":[{"name":"a","type":"library","version":"1.0.0","purl":"pkg:cargo/a@1.1.0","bom-ref":"a","scope":"required"}],"dependencies":[{"ref":"root","dependsOn":["a"]}]}`
	for path, raw := range map[string]string{original: doc, next: strings.Replace(doc, "1.1.0", "1.0.0", 1)} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
	}
	call(t, 1, nil, "validate", original, "--profile", "quality", "--inventory-scope", "delivery")
	call(t, 1, nil, "review", original, "--policy", "supplier", "--output", baseline)
	result := call(t, 0, nil, "revalidate", next, "--original", original, "--baseline", baseline)
	if result["comparison"].(map[string]any)["verifiedResolved"] != float64(1) {
		t.Fatal(result)
	}
	call(t, 0, nil, "diff", original, next, "--quality")
	call(t, 3, nil, "revalidate", next, "--original", next, "--baseline", baseline)
	if err := os.WriteFile(baseline, []byte(strings.Replace(string(read(t, baseline)), "DQ-02", "DQ-04", 1)), 0600); err != nil {
		t.Fatal(err)
	}
	call(t, 3, nil, "revalidate", next, "--original", original, "--baseline", baseline)
}
