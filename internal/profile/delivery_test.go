package profile

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func TestDeliveryRuleInventory(t *testing.T) {
	raw := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[
 {"name":"alpha","bom-ref":"r","version":"1.0.0","purl":"pkg:npm/beta@2.0.0","hashes":[{"alg":"SHA-256","content":"abc"}]},
 {"name":"missing","bom-ref":"r","purl":"not-a-coordinate"},
 {"name":"unknown","version":"unknown"},{"name":"unknown","version":"unknown"}],
 "dependencies":[{"ref":"absent","dependsOn":["r","lost","lost"]}]}`)
	var data Object
	if err := json.Unmarshal(raw, &data); err != nil {
		t.Fatal(err)
	}
	r := Delivery(&Document{Raw: data, Format: "CycloneDX", Version: "1.6", Encoding: "JSON"}, raw)
	rules := map[string]int{}
	ids := map[string]bool{}
	for _, task := range r.Tasks {
		rules[task.Rule]++
		if ids[task.ID] || task.Action == "" || task.Evidence == "" || task.Criterion == "" {
			t.Fatal(task)
		}
		ids[task.ID] = true
	}
	for i := 1; i <= 14; i++ {
		if rules[fmt.Sprintf("DQ-%02d", i)] == 0 {
			t.Errorf("missing rule %d", i)
		}
	}
	if !r.Complete || r.Links != 3 || r.Resolved != 0 {
		t.Fatal("incorrect coverage")
	}
}

func TestDeliveryScopeAndRevision(t *testing.T) {
	raw := `{"bomFormat":"CycloneDX","specVersion":"1.6","metadata":{"component":{"type":"firmware","name":"device","version":"3","bom-ref":"root"}},
 "components":[{"name":"a","version":"1.2.3","purl":"pkg:npm/a@1.2.2","bom-ref":"aa","scope":"required"},
 {"name":"gcc","scope":"excluded","bom-ref":"cc"}],"dependencies":[{"ref":"root","dependsOn":["aa"]}]}`
	format := Object{"format": "CYCLONEDX", "specificationVersion": "1.6", "status": "VALID"}
	check := func(data, scope string) Review {
		r, err := AssessDelivery([]byte(data), format, scope, "supplier", nil)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	versionMissing := strings.Replace(raw, `"version":"1.2.3",`, "", 1)
	versionUnknown := strings.Replace(raw, `"version":"1.2.3"`, `"version":"latest"`, 1)
	if d := CompareDelivery(check(versionMissing, "delivery"), check(versionUnknown, "delivery"), true); len(d.Resolved) != 0 || len(d.Review) == 0 {
		t.Fatal("a placeholder cannot close the missing version request", d)
	}
	before := check(raw, "delivery")
	if before.Folded != 1 || len(before.Tasks) != 1 || before.Tasks[0].Rule != "DQ-02" {
		t.Fatal(before)
	}
	fixed := strings.Replace(raw, "a@1.2.2", "a@1.2.3", 1)
	after := check(fixed, "delivery")
	if d := CompareDelivery(before, after, true); d.Removed != 0 || len(d.Resolved) != 1 || len(d.Review) != 0 {
		t.Fatal(d)
	}
	if d := CompareDelivery(before, after, false); len(d.Resolved) != 0 || len(d.Review) != 1 {
		t.Fatal(d)
	}
	if d := CompareDelivery(before, check(fixed, "full"), true); d.Comparable {
		t.Fatal(d)
	}
	if d := CompareDelivery(before, check(strings.Replace(fixed, `"dependsOn":["aa"]`, `"dependsOn":[]`, 1), "delivery"), true); d.LinksRemoved != 1 || len(d.Resolved) != 0 {
		t.Fatal(d)
	}
	if d := CompareDelivery(before, check(strings.Replace(fixed, "a@1.2.3", "a", 1), "delivery"), true); len(d.Resolved) != 0 {
		t.Fatal(d)
	}
	if d := CompareDelivery(before, check(strings.Replace(fixed, `"name":"a"`, `"name":"b"`, 1), "delivery"), true); d.Removed == 0 || len(d.Resolved) != 0 {
		t.Fatal(d)
	}
	if d := CompareDelivery(before, check(strings.Replace(fixed, `"version":"3"`, `"version":"4"`, 1), "delivery"), true); d.Comparable {
		t.Fatal(d)
	}
	if _, err := AssessDelivery([]byte(raw), format, "delivery", "supplier", &DeliveryEvidence{Source: "wrong"}); err == nil {
		t.Fatal("unbound decision")
	}
	conflict := check(strings.Replace(raw, `["aa"]`, `["aa","cc","missing"]`, 1), "delivery")
	if conflict.Items[1].Scope != "unknown" || conflict.Links != 3 || conflict.Resolved != 2 {
		t.Fatal(conflict)
	}
}

func TestDeliverySPDXAndIncompleteCounts(t *testing.T) {
	raw := []byte(`{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","documentDescribes":["SPDXRef-A"],
 "packages":[{"SPDXID":"SPDXRef-A","name":"a","versionInfo":"1.2.3","externalRefs":[{"referenceType":"purl","referenceLocator":"pkg:npm/a@1.3.0"}]}]}`)
	r, err := AssessDelivery(raw, Object{"format": "SPDX", "specificationVersion": "2.3", "status": "VALID"}, "full", "supplier", nil)
	if err != nil || r.Product != "a" || len(r.Tasks) != 1 || r.Tasks[0].Path != "/packages/0/externalRefs/0/referenceLocator" {
		t.Fatal(err, r)
	}
	many := &Document{Format: "CycloneDX", Encoding: "JSON", Raw: Object{"components": make([]any, 2100)}}
	if Delivery(many, nil).Complete {
		t.Fatal("truncation must be explicit")
	}
}
