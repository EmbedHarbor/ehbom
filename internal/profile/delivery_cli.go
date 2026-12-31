package profile

import (
	"errors"
	"strconv"
	"strings"

	purl "github.com/package-url/packageurl-go"
)

type ScopeDecision struct {
	Path     string `json:"path"`
	Scope    string `json:"scope"`
	Evidence string `json:"evidence"`
}
type DeliveryEvidence struct {
	Source    string          `json:"source"`
	Decisions []ScopeDecision `json:"decisions"`
}
type Review struct {
	DeliveryReport
	Policy    string            `json:"policy"`
	Inventory string            `json:"inventoryScope"`
	Evidence  *DeliveryEvidence `json:"scopeEvidence,omitempty"`
	Folded    int               `json:"folded"`
	Status    string            `json:"status"`
}

func AssessDelivery(raw []byte, format Object, scope, policy string, evidence *DeliveryEvidence) (Review, error) {
	a := assessment{raw: raw, format: format, kind: strings.ToUpper(text(format, "format")), version: text(format, "specificationVersion")}
	doc, err := a.parse()
	if err != nil {
		return Review{}, err
	}
	r := Review{DeliveryReport: Delivery(doc, raw), Policy: policy, Inventory: scope, Evidence: evidence}
	r.FormatStatus = text(format, "status")
	if r.FormatStatus != "VALID" && r.FormatStatus != "INVALID" {
		r.Complete = false
	}
	paths := map[string]*DeliveryItem{}
	for i := range r.Items {
		item := &r.Items[i]
		paths[item.Path] = item
	}
	if evidence != nil {
		invalid := errors.New("invalid scope evidence")
		if evidence.Source != r.Source {
			return Review{}, invalid
		}
		used := map[string]bool{}
		for _, d := range evidence.Decisions {
			item := paths[d.Path]
			if item == nil || used[d.Path] || item.Basis == "Product subject" || (d.Scope != "included" && d.Scope != "excluded") || strings.TrimSpace(d.Evidence) == "" || len([]rune(d.Evidence)) > 256 {
				return Review{}, invalid
			}
			used[d.Path] = true
			item.Scope = d.Scope
			item.Basis = d.Evidence
		}
	}
	visible := []DeliveryTask{}
	if r.FormatStatus == "INVALID" {
		d := deliveryRules["FORMAT"]
		visible = append(visible, DeliveryTask{"REQ-FORMAT", "FORMAT", d.title, d.category, "", "", "Invalid format", d.action, d.evidence, d.criterion, ""})
	}
	for _, task := range r.Tasks {
		if item := paths[task.Owner]; scope == "delivery" && item != nil && item.Scope == "excluded" {
			r.Folded++
			continue
		}
		visible = append(visible, task)
	}
	if scope == "delivery" {
		d := deliveryRules["SCOPE"]
		seq := map[string]int{}
		for _, item := range r.Items {
			if item.Scope == "unknown" {
				seq[item.Key]++
				visible = append(visible, DeliveryTask{"REQ-SCOPE-" + item.Key + "-" + strconv.Itoa(seq[item.Key]), "SCOPE", d.title, d.category, item.Path, item.Path, item.Name, d.action, d.evidence, d.criterion, ""})
			}
		}
	}
	r.Tasks = visible
	r.Status = "PASSED"
	for _, t := range visible {
		if t.Category == "recommendation" && policy != "strict" {
			r.Status = "WARNING"
			continue
		}
		r.Status = "FAILED"
		break
	}
	if !r.Complete {
		r.Status = "PARTIAL"
	}
	return r, nil
}

type DeliveryDelta struct {
	Comparable   bool     `json:"comparable"`
	Resolved     []string `json:"verifiedResolved"`
	Remaining    []string `json:"stillPresent"`
	Review       []string `json:"needsReview"`
	New          []string `json:"newIssues"`
	Added        int      `json:"added"`
	Removed      int      `json:"removed"`
	Versions     int      `json:"versionChanges"`
	Scope        int      `json:"scopeChanges"`
	LinksRemoved int      `json:"linksRemoved"`
}

func CompareDelivery(a, b Review, revision bool) DeliveryDelta {
	d := DeliveryDelta{Resolved: []string{}, Remaining: []string{}, Review: []string{}, New: []string{}}
	d.Comparable = a.Complete && b.Complete && a.Profile == b.Profile && a.Policy == b.Policy && a.Inventory == b.Inventory && a.Format == b.Format && a.Product != "" && a.Product == b.Product && !deliveryPlaceholder(a.Release) && !deliveryPlaceholder(b.Release) && (!revision || a.Release == b.Release)
	left, right := map[string][]DeliveryItem{}, map[string][]DeliveryItem{}
	prior := map[string]DeliveryItem{}
	for _, it := range a.Items {
		left[it.Key] = append(left[it.Key], it)
		prior[it.Path] = it
	}
	for _, it := range b.Items {
		right[it.Key] = append(right[it.Key], it)
	}
	for key, old := range left {
		now := right[key]
		d.Removed += max(0, len(old)-len(now))
		if len(old) == 1 && len(now) == 1 {
			if now[0].Version != old[0].Version {
				d.Versions++
			}
			if now[0].Scope != old[0].Scope {
				d.Scope++
			}
		}
	}
	for key, now := range right {
		d.Added += max(0, len(now)-len(left[key]))
	}
	edges := map[string]bool{}
	for _, edge := range b.Edges {
		edges[edge] = true
	}
	for _, edge := range a.Edges {
		if !edges[edge] {
			d.LinksRemoved++
		}
	}
	oldIDs, newIDs := map[string]bool{}, map[string]bool{}
	for _, t := range b.Tasks {
		newIDs[t.ID] = true
	}
	for _, t := range a.Tasks {
		oldIDs[t.ID] = true
		if !d.Comparable {
			d.Review = append(d.Review, t.ID)
			continue
		}
		if t.Owner != "" && (len(left[prior[t.Owner].Key]) != 1 || len(right[prior[t.Owner].Key]) != 1) {
			d.Review = append(d.Review, t.ID)
			continue
		}
		if newIDs[t.ID] {
			d.Remaining = append(d.Remaining, t.ID)
			continue
		}
		safe := revision && b.FormatStatus == "VALID" && d.Removed == 0 && d.LinksRemoved == 0
		if t.Owner != "" {
			it := prior[t.Owner]
			matches := right[it.Key]
			safe = safe && len(matches) == 1 && len(left[it.Key]) == 1
			if safe {
				next := matches[0]
				safe = it.Ref == next.Ref && (it.Scope == next.Scope || t.Rule == "SCOPE") && (it.Purl == "" || next.Purl != "")
				if t.Rule == "DQ-14" && next.HashCount < it.HashCount {
					safe = false
				}
				if t.Rule == "DQ-08" || t.Rule == "DQ-09" {
					safe = safe && !deliveryPlaceholder(next.Version)
				}
				if t.Rule == "DQ-02" {
					parsed, e := purl.FromString(next.Purl)
					safe = safe && e == nil && !deliveryPlaceholder(parsed.Version) && !deliveryPlaceholder(next.Version)
				}
			}
		}
		if safe {
			d.Resolved = append(d.Resolved, t.ID)
		} else {
			d.Review = append(d.Review, t.ID)
		}
	}
	for _, t := range b.Tasks {
		if !oldIDs[t.ID] {
			d.New = append(d.New, t.ID)
		}
	}
	return d
}
