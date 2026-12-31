package profile

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	purl "github.com/package-url/packageurl-go"
)

// Delivery is independent of the normative assessment and the comprehensive score.
// The same wire contract is used by offline reviews and the authenticated service.
const DeliveryProfile = "delivery-quality-v1"

type DeliveryItem struct {
	Key       string `json:"key"`
	Path      string `json:"path"`
	Ref       string `json:"ref"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Purl      string `json:"purl"`
	Scope     string `json:"scope"`
	Basis     string `json:"basis"`
	HashCount int    `json:"hashCount"`
}
type DeliveryTask struct {
	ID        string `json:"id"`
	Rule      string `json:"rule"`
	Title     string `json:"title"`
	Category  string `json:"category"`
	Owner     string `json:"owner"`
	Path      string `json:"path"`
	Detail    string `json:"detail"`
	Action    string `json:"action"`
	Evidence  string `json:"evidence"`
	Criterion string `json:"criterion"`
	Related   string `json:"related,omitempty"`
}
type DeliveryReport struct {
	FormatStatus string         `json:"formatStatus"`
	Profile      string         `json:"profileId"`
	Source       string         `json:"source"`
	Format       string         `json:"format"`
	Product      string         `json:"product"`
	Release      string         `json:"release"`
	Complete     bool           `json:"complete"`
	Items        []DeliveryItem `json:"items"`
	Tasks        []DeliveryTask `json:"tasks"`
	Edges        []string       `json:"edges"`
	Links        int            `json:"links"`
	Resolved     int            `json:"resolved"`
}
type instruction struct{ category, title, action, evidence, criterion string }

var deliveryRules = map[string]instruction{
	"DQ-01":  {"correction", "Invalid Package URL", "Rebuild the PURL from the package coordinate.", "Package manager record", "The corrected identifier parses and identifies the same package."},
	"DQ-02":  {"evidence", "Component and PURL versions disagree", "Verify the shipped release and reconcile both declarations.", "Release-specific build or package manifest", "Both versions identify the evidenced release."},
	"DQ-03":  {"evidence", "Conflicting component identities", "Confirm the package identity and reconcile identifiers.", "Source or package manager record", "The declaration has one consistent package identity."},
	"DQ-04":  {"correction", "Duplicate reference", "Assign unique IDs and redirect each affected link.", "Declaration and reference mapping", "Every local identifier has one owner."},
	"DQ-05":  {"correction", "Missing reference target", "Restore the declared target or correct the reference.", "Build dependency graph", "The target resolves uniquely and the dependency is retained."},
	"DQ-06":  {"correction", "Missing reference source", "Restore the declaration or correct the source.", "Build dependency graph", "The source resolves uniquely and the dependency is retained."},
	"DQ-07":  {"correction", "Ambiguous reference", "Disambiguate declarations and select the intended endpoint.", "Source-to-target mapping", "Each endpoint resolves to its intended declaration."},
	"DQ-08":  {"evidence", "Missing component version", "Provide the installed version.", "Build manifest or lockfile", "The same component carries a concrete version."},
	"DQ-09":  {"evidence", "Placeholder version", "Replace the placeholder with an evidenced version.", "Release-specific package record", "The version is concrete and traceable."},
	"DQ-10":  {"recommendation", "Repeated declaration", "Check whether these occurrences are distinct before merging.", "Occurrence mapping", "No unintentional copies remain and links are preserved."},
	"DQ-11":  {"recommendation", "Repeated dependency", "Remove only the redundant copy of the link.", "Build graph", "One equivalent link remains."},
	"DQ-12":  {"evidence", "Product identity unclear", "Identify the product and release described by this SBOM.", "Release record", "One product and version are identifiable."},
	"DQ-13":  {"recommendation", "Dependency coverage unclear", "Declare direct dependencies or explain missing coverage.", "Build graph and coverage statement", "The product has a verifiable dependency declaration."},
	"DQ-14":  {"evidence", "Digest shape conflicts with algorithm", "Recompute the digest from the delivered artifact.", "Artifact and digest record", "The digest has the expected hexadecimal length and matches the artifact."},
	"FORMAT": {"correction", "Format check failed", "Correct the file against its declared specification.", "Original format diagnostics", "The revised file passes the same format checks."},
	"SCOPE":  {"evidence", "Delivery scope unknown", "Confirm inclusion or exclusion for this build.", "Image manifest or delivery record", "A file-bound scope decision has been recorded."},
}

func deliveryID(values ...string) string {
	data, _ := json.Marshal(values)
	return fmt.Sprintf("%x", sha256.Sum256(data))[:24]
}
func deliveryPlaceholder(version string) bool {
	return strings.TrimSpace(version) == "" || cisaUnknown(version) || strings.EqualFold(version, "latest") || strings.TrimSpace(version) != version || version == "-"
}

func Delivery(doc *Document, raw []byte) DeliveryReport {
	r := DeliveryReport{Profile: DeliveryProfile, Source: fmt.Sprintf("%x", sha256.Sum256(raw)), Format: doc.Format + " " + doc.Version, Complete: true, Items: []DeliveryItem{}, Tasks: []DeliveryTask{}, Edges: []string{}}
	// Bound returned evidence independently of parser limits. Never treat truncation as success.
	bounded := func(s string) string {
		if len(s) > 512 {
			r.Complete = false
			return string([]rune(s[:512])[:128]) + "…"
		}
		return s
	}
	counts := map[string]int{}
	add := func(rule, owner, path, detail, related, identity string) {
		if len(r.Tasks) >= 2000 {
			r.Complete = false
			return
		}
		d := deliveryRules[rule]
		if rule == "DQ-02" && strings.HasPrefix(detail, "VERSION_UNCERTAIN") {
			d.title = "Version equivalence needs review"
		}
		key := deliveryID(rule, identity)
		counts[key]++
		id := "REQ-" + key + "-" + strconv.Itoa(counts[key])
		r.Tasks = append(r.Tasks, DeliveryTask{id, rule, d.title, d.category, owner, bounded(path), bounded(detail), d.action, d.evidence, d.criterion, bounded(related)})
	}
	refs := map[string][]string{}

	external := map[string]bool{}
	declare := func(id, path string) {
		if id == "" {
			return
		}
		if len(refs[id]) > 0 {
			add("DQ-04", "", path, id, refs[id][0], id)
		}
		refs[id] = append(refs[id], path)
	}
	roots := map[string]bool{}
	dependency := map[string]bool{}
	requiredByProduct := map[string]bool{}
	type link struct{ from, to, kind, source, target string }
	var links []link
	cdx := doc.Format == "CycloneDX"
	ld := doc.Encoding == "JSON-LD"
	rawDoc := doc.Raw
	idx := func(base string, i int) string { return base + "/" + strconv.Itoa(i) }
	refField, versionField := "/bom-ref", "/version"
	if !cdx {
		refField, versionField = "/SPDXID", "/versionInfo"
	}
	if ld {
		refField, versionField = "/spdxId", "/software_packageVersion"
		r.Complete = false
	}
	if doc.Encoding != "JSON" && !ld {
		r.Complete = false
	}
	if cdx {
		var services func([]any, string)
		services = func(list []any, base string) {
			for i, item := range list {
				path := idx(base, i)
				s := obj(item)
				declare(text(s, "bom-ref"), path+refField)
				services(arr(s["services"]), path+"/services")
			}
		}
		services(arr(rawDoc["services"]), "/services")
		for i, item := range arr(rawDoc["dependencies"]) {
			row := obj(item)
			from := text(row, "ref")
			path := idx("/dependencies", i)
			dependency[from] = dependency[from] || len(arr(row["dependsOn"])) > 0
			if from != "" && from == text(doc.Root, "bom-ref") {
				for _, v := range arr(row["dependsOn"]) {
					requiredByProduct[str(v)] = true
				}
			}
			links = append(links, link{from, "", "source", path + "/ref", ""})
			for _, kind := range []string{"dependsOn", "provides"} {
				for j, to := range arr(row[kind]) {
					links = append(links, link{from, str(to), kind, "", idx(path+"/"+kind, j)})
				}
			}
		}
	} else if !ld {
		declare(text(rawDoc, "SPDXID"), refField)
		for _, table := range []string{"files", "snippets"} {
			for i, item := range arr(rawDoc[table]) {
				declare(text(obj(item), "SPDXID"), idx("/"+table, i)+refField)
			}
		}
		for _, item := range arr(rawDoc["externalDocumentRefs"]) {
			external[text(obj(item), "externalDocumentId")] = true
		}
		for i, item := range arr(rawDoc["documentDescribes"]) {
			roots[str(item)] = true
			links = append(links, link{"", str(item), "documentDescribes", "", idx("/documentDescribes", i)})
		}
		for i, item := range arr(rawDoc["relationships"]) {
			rel := obj(item)
			from, to, kind := text(rel, "spdxElementId"), text(rel, "relatedSpdxElement"), text(rel, "relationshipType")
			path := idx("/relationships", i)
			if kind == "DESCRIBES" && from == text(rawDoc, "SPDXID") {
				roots[to] = true
			}
			if kind == "DESCRIBED_BY" && to == text(rawDoc, "SPDXID") {
				roots[from] = true
			}
			if kind == "DEPENDS_ON" {
				dependency[from] = true
			}
			if strings.HasSuffix(kind, "DEPENDENCY_OF") {
				dependency[to] = true
			}
			links = append(links, link{from, to, kind, path + "/spdxElementId", path + "/relatedSpdxElement"})
		}
	} else {
		for i, item := range arr(rawDoc["@graph"]) {
			row := obj(item)
			id := text(row, "spdxId")
			p := idx("/@graph", i)
			if id == "" {
				id = text(row, "@id")
			}
			if text(row, "type") != "software_Package" {
				declare(id, p+refField)
			}
			for _, v := range bsiSPDXRefs(row["rootElement"]) {
				roots[v] = true
			}
			if text(row, "type") == "Relationship" {
				from, kind := text(row, "from"), text(row, "relationshipType")
				for j, to := range bsiSPDXRefs(row["to"]) {
					if kind == "dependsOn" {
						dependency[from] = true
					}
					target := p + "/to"
					if arr(row["to"]) != nil {
						target = idx(target, j)
					}
					links = append(links, link{from, to, kind, p + "/from", target})
				}
			}
		}
	}
	rootRef := ""
	exact := map[string]string{}
	components := func(c Object, path string) {
		ref, name, version, coord := doc.Ref(c), text(c, "name"), doc.VersionOf(c), doc.PURL(c)
		if ld {
			ref = text(c, "spdxId")
			if ref == "" {
				ref = text(c, "@id")
			}
			version = text(c, "software_packageVersion")
			coord = text(c, "software_packageUrl")
		}
		declare(ref, path+refField)
		primary := path == "/metadata/component" || !cdx && len(roots) == 1 && roots[ref]
		if primary {
			rootRef = ref
			r.Product = bounded(name)
			r.Release = bounded(version)
		}
		scope, basis := "unknown", "No delivery evidence"
		if cdx && text(c, "scope") == "excluded" {
			scope, basis = "excluded", "Declared scope: excluded"
			if requiredByProduct[ref] {
				scope, basis = "unknown", "Excluded declaration conflicts with a product dependency"
			}
		}
		if cdx && text(c, "scope") == "required" {
			scope, basis = "included", "Declared scope: required"
		}
		if primary {
			scope, basis = "included", "Product subject"
		}
		family := text(c, "group")
		if p, e := purl.FromString(coord); e == nil {
			family = p.Type + "/" + p.Namespace + "/" + p.Name
		}
		key := deliveryID(name, family, text(c, "type"))

		r.Items = append(r.Items, DeliveryItem{key, bounded(path), bounded(ref), bounded(name), bounded(version), bounded(coord), scope, basis, len(arr(c["hashes"])) + len(arr(c["checksums"]))})
		item := func(rule, location, detail, related string) { add(rule, path, location, detail, related, key) }
		if strings.TrimSpace(version) == "" {
			item("DQ-08", path+versionField, "Missing", "")
		} else if deliveryPlaceholder(version) {
			item("DQ-09", path+versionField, version, "")
		}
		coordinates := map[string]bool{}
		check := func(value, location string) {
			parsed, e := purl.FromString(value)
			if e != nil {
				item("DQ-01", location, value, "")
				return
			}
			coordinates[parsed.String()] = true
			if len(coordinates) > 1 || (parsed.Type == "cargo" || parsed.Type == "npm") && name != "" && !strings.EqualFold(name, parsed.Name) && !strings.EqualFold(name, parsed.Namespace+"/"+parsed.Name) {
				item("DQ-03", location, name+" / "+value, path+"/name")
			}
			if code, why := versionPairObservation(name, version, parsed); code != "" {
				item("DQ-02", location, code+" · "+version+" / "+value+" · "+why, path+versionField)
			}
		}
		if cdx {
			if _, ok := c["purl"]; ok {
				check(coord, path+"/purl")
			}
		} else if ld {
			if coord != "" {
				check(coord, path+"/software_packageUrl")
			}
		} else {
			for i, item := range arr(c["externalRefs"]) {
				x := obj(item)
				if text(x, "referenceType") == "purl" {
					check(text(x, "referenceLocator"), idx(path+"/externalRefs", i)+"/referenceLocator")
				}
			}
		}
		hashes, alg, content := "hashes", "alg", "content"
		if !cdx {
			hashes, alg, content = "checksums", "algorithm", "checksumValue"
		}
		for i, h := range arr(c[hashes]) {
			x := obj(h)
			a, v := text(x, alg), text(x, content)
			size := map[string]int{"MD5": 32, "SHA1": 40, "SHA224": 56, "SHA256": 64, "SHA384": 96, "SHA512": 128, "SHA3256": 64, "SHA3384": 96, "SHA3512": 128, "BLAKE2B256": 64, "BLAKE2B384": 96, "BLAKE2B512": 128, "BLAKE3": 64}[strings.ToUpper(strings.ReplaceAll(a, "-", ""))]
			if size > 0 && (len(v) != size || strings.Trim(v, "abcdefABCDEF0123456789") != "") {
				item("DQ-14", idx(path+"/"+hashes, i)+"/"+content, fmt.Sprintf("%s · %d characters, expected %d hexadecimal characters", a, len(v), size), idx(path+"/"+hashes, i)+"/"+alg)
			}
		}
		// Match exact copies only. Distinct occurrences with their own IDs remain distinct.
		if len(arr(c["components"])) == 0 && path != "/metadata/component" {
			data, _ := json.Marshal(c)
			digest := fmt.Sprintf("%x", sha256.Sum256(data))
			if previous := exact[digest]; previous != "" {
				item("DQ-10", path, name, previous)
			} else {
				exact[digest] = path
			}
		}
	}
	if ld {
		for i, v := range arr(rawDoc["@graph"]) {
			if text(obj(v), "type") == "software_Package" {
				components(obj(v), idx("/@graph", i))
			}
		}
	} else {
		visitComponents(doc, components)
	}
	if r.Product == "" || deliveryPlaceholder(r.Release) || rootRef != "" && len(refs[rootRef]) != 1 {
		p := "/metadata/component"
		if !cdx {
			p = "/documentDescribes"
		}
		if ld {
			p = "/@graph"
		}
		add("DQ-12", "", p, "Product or release is not uniquely identified", "", "product")
	}
	if len(r.Items) > 1 && (rootRef == "" || !dependency[rootRef] || len(links) == 0) {
		p := "/dependencies"
		if !cdx {
			p = "/relationships"
		}
		if ld {
			p = "/@graph"
		}
		add("DQ-13", "", p, "No direct dependency declaration for the product", "", "coverage")
	}
	seen := map[string]string{}
	for _, l := range links {
		id := deliveryID(l.from, l.to, l.kind)
		if l.target == "" && !dependency[l.from] && len(refs[l.from]) != 1 {
			r.Edges = append(r.Edges, id)
		}
		endpoint := func(v, p, rule string) bool {
			if p == "" {
				return true
			}
			if len(refs[v]) == 1 {
				return true
			}
			if len(refs[v]) > 1 {
				add("DQ-07", "", p, v, refs[v][0], id)
				return false
			}
			if cdx && cdxExternalID.MatchString(v) || !cdx && (v == "NONE" || v == "NOASSERTION" || external[strings.SplitN(v, ":", 2)[0]]) {
				r.Complete = false
				return false
			}
			add(rule, "", p, v, "", id)
			return false
		}
		src := endpoint(l.from, l.source, "DQ-06")
		if l.target == "" {
			continue
		}
		dst := endpoint(l.to, l.target, "DQ-05")
		r.Links++
		if src && dst && (l.from == "" || len(refs[l.from]) == 1) {
			r.Resolved++
		}
		if old := seen[id]; old != "" {
			add("DQ-11", "", l.target, l.from+" → "+l.to, old, id)
		}
		seen[id] = l.target
		if len(r.Edges) < 100000 {
			r.Edges = append(r.Edges, id)
		} else {
			r.Complete = false
		}
	}
	return r
}
