package cli

import (
	"context"
	"fmt"
	"io"
	"reflect"
	"slices"

	"github.com/embedharbor/ehbom/internal/profile"
	c "github.com/embedharbor/ehbom/pkg/contract"
	"github.com/embedharbor/ehbom/pkg/engine"
)

func (o options) delivery(ctx context.Context, raw []byte, out io.Writer) (any, int, error) {
	f := o.values
	scope, policy := f["inventory-scope"], f["policy"]
	if scope == "" {
		scope = "full"
	}
	if policy == "" {
		policy = "supplier"
	}
	if !slices.Contains([]string{"full", "delivery"}, scope) || !slices.Contains([]string{"supplier", "strict"}, policy) || o.command == "diff" && f["quality"] == "" || o.command == "validate" && (len(o.profiles) != 1 || o.profiles[0] != "quality" || f["lock"] != "" || f["strict"] != "" || f["export-lock"] != "" || f["detached-signature"] != "") {
		return nil, 2, usage
	}
	var evidence *profile.DeliveryEvidence
	if p := f["scope-evidence"]; p != "" {
		data, e := o.read(p, c.MaxFacts)
		if e != nil {
			return nil, 2, e
		}
		evidence = &profile.DeliveryEvidence{}
		if c.Decode(data, evidence) != nil {
			return nil, 2, usage
		}
	}
	run := func(b []byte, proof *profile.DeliveryEvidence) (profile.Review, error) {
		if engine.Protected(b) {
			return profile.Review{}, engine.ErrSource
		}
		selection, _ := c.Selection(nil, false, false)
		format, err := engine.Validate(ctx, b, selection)
		if err != nil {
			return profile.Review{}, err
		}
		result, _ := format.Assessment["format"].(map[string]any)
		return profile.AssessDelivery(b, result, scope, policy, proof)
	}
	var baseline *profile.Review
	if o.command == "revalidate" {
		data, e := o.read(f["baseline"], c.MaxRecord)
		if e != nil {
			return nil, 2, e
		}
		var saved profile.Review
		if c.Decode(data, &saved) != nil {
			return nil, 3, engine.ErrLock
		}
		if f["inventory-scope"] == "" {
			scope = saved.Inventory
		}
		if f["policy"] == "" {
			policy = saved.Policy
		}
		if !slices.Contains([]string{"full", "delivery"}, scope) || !slices.Contains([]string{"supplier", "strict"}, policy) {
			return nil, 3, engine.ErrLock
		}
		original, e := o.read(f["original"], c.MaxSource)
		if e != nil {
			return nil, 2, e
		}
		fresh, e := run(original, saved.Evidence)
		if e != nil || !reflect.DeepEqual(fresh, saved) {
			return nil, 3, engine.ErrLock
		}
		baseline = &fresh
	} else if o.command == "diff" {
		old, e := run(raw, nil)
		if e != nil {
			return nil, 3, e
		}
		baseline = &old
		raw, e = o.read(o.pos[1], c.MaxSource)
		if e != nil {
			return nil, 2, e
		}
	}
	r, err := run(raw, evidence)
	if err != nil {
		return nil, 3, err
	}
	exit := 0
	if r.Status == "FAILED" {
		exit = 1
	}
	if !r.Complete {
		exit = 4
	}
	counts := map[string]int{}
	for _, t := range r.Tasks {
		counts[t.Category]++
	}
	summary := c.Object{"kind": "delivery-review", "profile": r.Profile, "scope": scope, "policy": policy, "status": r.Status, "formatStatus": r.FormatStatus, "components": len(r.Items), "tasks": counts, "folded": r.Folded, "links": r.Links, "resolvedLinks": r.Resolved}
	var output any = r
	if baseline != nil {
		delta := profile.CompareDelivery(*baseline, r, o.command == "revalidate")
		if !delta.Comparable {
			exit = 3
		} else if o.command == "revalidate" && (len(delta.Review) > 0 || delta.Removed > 0 || delta.LinksRemoved > 0) {
			exit = 1
		}
		output = c.Object{"baseline": baseline.Source, "current": r, "comparison": delta}
		summary["comparison"] = c.Object{"comparable": delta.Comparable, "verifiedResolved": len(delta.Resolved), "stillPresent": len(delta.Remaining), "needsReview": len(delta.Review), "newIssues": len(delta.New), "added": delta.Added, "removed": delta.Removed, "versionChanges": delta.Versions, "linksRemoved": delta.LinksRemoved, "scopeChanges": delta.Scope}
	}
	summary["exitCode"] = exit
	path := f["output"]
	if path == "" {
		path = f["details"]
	}
	if err := writeJSON(path, output); err != nil {
		return nil, 2, err
	}
	if f["json"] == "" {
		fmt.Fprintf(out, "Data quality: %s · Format: %s · %s inventory · %d components · %d/%d links resolved\n", r.Status, r.FormatStatus, scope, len(r.Items), r.Resolved, r.Links)
		for _, t := range r.Tasks[:min(50, len(r.Tasks))] {
			fmt.Fprintf(out, "%s %s %s %q — %s\n", t.Rule, t.Category, t.Title, t.Path, t.Action)
		}
		if len(r.Tasks) > 50 {
			fmt.Fprintln(out, "Showing 50 tasks. Export the full private report for all tasks.")
		}
		if v, ok := summary["comparison"]; ok {
			fmt.Fprintln(out, "Comparison:", v)
		}
		fmt.Fprintf(out, "%d tasks · %d folded · exit %d\n", len(r.Tasks), r.Folded, exit)
		return nil, exit, nil
	}
	return summary, exit, nil
}
