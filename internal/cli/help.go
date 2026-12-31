package cli

import (
	"fmt"
	"strings"
)

// Parse and document flags from the same definitions. Only these fixed names
// and descriptions may appear in a usage diagnostic.
type optionSpec struct {
	value, description string
}

var flags = map[string]optionSpec{
	"inventory-scope":    {"MODE", "Choose full (default) or delivery for quality."},
	"scope-evidence":     {"PATH", "Digest-bound component scope decisions (JSON)."},
	"policy":             {"NAME", "Supplier (default) or strict quality policy."},
	"output":             {"PATH", "Save a new private delivery report (JSON)."},
	"original":           {"PATH", "Original SBOM bound to the saved review."},
	"baseline":           {"PATH", "Private report produced by review --output."},
	"quality":            {"", "Compare delivery quality across two releases."},
	"profile":            {"LIST", "Select format (default), cisa, bsi, cra or all.\nFormat always runs. Use commas or repeat --profile.\nProfiles include CISA 2026, BSI TR-03183-2 v2.1.0\nand EU CRA SBOM Readiness."},
	"strict":             {"", "Require an embedded signature with the CISA profile.\nThis check does not establish signer trust."},
	"detached-signature": {"", "Declare a detached signature and prevent repairs."},
	"lock":               {"PATH", "Reuse the input and settings in a saved run lock.\nOmit --profile, --strict and --detached-signature."},
	"details":            {"PATH", "Save full JSON with evidence to a new private file."},
	"export-lock":        {"PATH", "Save input digest and settings to a new lock file."},
	"facts":              {"PATH", "Read facts for this source. Use one JSON object or\nan array of 2–32 diagnostic repairs."},
	"out":                {"PATH", "Write a new file. Existing paths are refused."},
	"out-dir":            {"DIR", "Create a new directory under an existing parent."},
	"plan":               {"PATH", "Read the exact plan you reviewed with preview."},
	"accept-plan":        {"SHA256", "Supply approvalSha256 from the reviewed preview."},
	"bundle":             {"DIR", "Read the complete directory created by apply."},
	"include-details":    {"", "Embed private evidence from a full assessment."},
	"json":               {"", "Use machine-readable JSON for output and errors."},
	"interactive":        {"", "Choose one or more repairs by number, e.g. 1,3-5.\nReview the combined changes, then confirm once\nwith y. The default answer is no."},
	"last":               {"", "Restore the latest active fix in this working directory."},
	"id":                 {"ID", "Restore a specific active fix listed by history."},
}

func (f optionSpec) label(name string) string {
	return strings.TrimSpace("--" + name + " " + f.value)
}

type commandSpec struct {
	name, summary, args    string
	required, optional     string
	input, examples, exits string
}

const assessmentFlags = "profile strict detached-signature lock details export-lock"
const sbomInput = "FILE   CycloneDX 1.4–1.7 JSON, SPDX 2.3 JSON or SPDX 3.0.1 JSON-LD.\n         Use - to read from standard input."
const originalInput = "ORIGINAL   The unchanged SBOM used by apply. Keep the original file."
const validationExits = "0 ALLOW   1 BLOCK   2 Usage or file error   3 Unsupported or lock mismatch\n  4 Incomplete assessment"
const repairExits = "0 Operation completed   2 Usage or file error   3 Lock mismatch\n  4 Incomplete assessment   5 Repair refused"

var commands = []commandSpec{
	{name: "review", args: "FILE", optional: "inventory-scope scope-evidence policy output", summary: "Create a supplier remediation checklist.", input: "FILE   CycloneDX or SPDX JSON.", examples: "ehbom review bom.json --policy supplier --output review.json", exits: validationExits},
	{name: "revalidate", args: "FILE", required: "baseline original", optional: "inventory-scope scope-evidence policy output", summary: "Recheck the same delivery against a saved supplier review.", input: "FILE   Revised CycloneDX or SPDX JSON.", examples: "ehbom revalidate revised.json --baseline review.json --original bom.json", exits: validationExits},
	{name: "diff", args: "BEFORE AFTER", required: "quality", optional: "inventory-scope scope-evidence policy output", summary: "Show release changes without automatically closing prior requests.", input: "BEFORE AFTER   Two JSON inventories.", examples: "ehbom diff old.json new.json --quality", exits: validationExits},
	{
		name: "inspect", args: "FILE", optional: assessmentFlags,
		summary:  "See the SBOM overview, components, dependencies and findings.",
		input:    sbomInput + "\n\n  A completed inspection may contain failures. Use validate for a CI check.",
		examples: "./ehbom inspect testdata/author.json\n./ehbom inspect testdata/spdx3.json\n./ehbom inspect testdata/author.json --profile all --details inspect.json\ncat testdata/author.json | ./ehbom inspect - --json",
		exits:    "0 Inspection completed   1 Protected input   2 Usage or file error\n  3 Unsupported or lock mismatch   4 Incomplete assessment",
	},
	{
		name: "validate", args: "FILE", optional: assessmentFlags + " inventory-scope scope-evidence policy",
		summary:  "Check selected profiles or use --profile quality for a delivery gate.",
		input:    sbomInput + "\n\n  ALLOW applies only to the selected checks. Review any coverage gaps.",
		examples: "./ehbom validate testdata/author.json\n./ehbom validate testdata/author.json --profile all --details checks.json\n./ehbom validate testdata/author.json --profile cisa,bsi --strict --json\ncat testdata/author.json | ./ehbom validate - --profile cra",
		exits:    validationExits + "\n\n  The author sample passes Format alone. With --profile all it returns\n  BLOCK (1) because required information is missing.",
	},
	{
		name: "fix", args: "FILE", required: "interactive", optional: "profile strict detached-signature lock facts out",
		summary:  "Review and apply one or more repairs in a single revision.",
		input:    "FILE   Original SBOM on disk. Keep it and the saved revision for undo.\n  All profiles run by default. Enter only known facts, or supply --facts\n  to review an existing facts file. Use plan, preview and apply for CI.\n  Saves NAME.fixed.json in the current directory. Each run has a private\n  bundle in local history. Use history here to find the bundle and ID.\n  Enter up to 32 numbers in the order you want to answer. Leave a\n  required answer blank to cancel all. Conflicts or a failed repair\n  block the whole batch. One undo restores the original bytes.\n  Missing product in CycloneDX 1.6 or 1.7? Select CRA-003 + CRA-005\n  to declare the product, its two license roles, direct dependencies\n  and coverage. Use [] only when you know there are no direct\n  dependencies. Unknown facts? Leave the answer blank to cancel.",
		examples: "./ehbom fix testdata/author.json --interactive\n./ehbom fix testdata/author.json --interactive --facts testdata/author-facts.json --out example.json\n./ehbom history\n./ehbom undo --last",
		exits:    repairExits + "\n  Enter or n cancels (0). Ctrl+C interrupts the prompt (130).\n  Cancelling writes nothing. Check the overall decision separately.",
	},
	{
		name:     "history",
		summary:  "List interactive repairs in this directory, newest first.",
		input:    "History is private to the current user and working directory.\n  Records include local SBOM data. Keep the originals and saved files.\n  JSON omits file paths. Batch records include the repair count.\n  Explicit low-level apply bundles stay separate.",
		examples: "./ehbom history\n./ehbom history --json",
		exits:    "0 Listed (possibly empty)   2 Usage or file error   5 Invalid history",
	},
	{
		name: "plan", args: "FILE", required: "facts out", optional: "profile strict lock detached-signature",
		summary:  "Propose a repair using facts you supply. Leave the source intact.",
		input:    "FILE   The original SBOM on disk. Facts must match its SHA-256 digest.\n  Review the target and value in testdata/facts.json for a worked example.\n  A signed or read-only input cannot be repaired.",
		examples: "./ehbom plan testdata/bom.json --facts testdata/facts.json --out plan.json\n./ehbom preview plan.json",
		exits:    repairExits,
	},
	{
		name: "preview", args: "PLAN",
		summary:  "Show the proposed edits and the digest needed for approval.",
		input:    "PLAN   A private JSON plan created by ehbom plan.\n  Check each target, previous value and proposed value before using\n  approvalSha256 with apply. Preview makes no changes.",
		examples: "./ehbom preview plan.json",
		exits:    "0 Preview displayed   2 Usage or file error   4 Size limit   5 Invalid plan",
	},
	{
		name: "apply", args: "FILE", required: "facts plan accept-plan out-dir",
		summary:  "Apply an approved plan and verify the revised SBOM.",
		input:    "FILE   The unchanged source used to create the plan.\n  Use the same facts. Review the plan, then enter its approvalSha256.\n  The new directory contains revised.json, reports, locks and a receipt.",
		examples: "./ehbom preview plan.json\nread -r approval\n./ehbom apply testdata/bom.json --facts testdata/facts.json \\\n  --plan plan.json --accept-plan \"$approval\" --out-dir result",
		exits:    repairExits + "\n  Check the receipt's gate. A successful repair can still leave BLOCK.",
	},
	{
		name: "reassess", args: "ORIGINAL", required: "bundle", optional: "details",
		summary:  "Recheck the source, revised SBOM and repair records.",
		input:    originalInput + "\n  Recompute both assessments and report the revised file's decision.",
		examples: "./ehbom reassess testdata/bom.json --bundle result --details verified.json",
		exits:    validationExits + "   5 Invalid repair bundle",
	},
	{
		name: "undo", args: "ORIGINAL", required: "bundle out-dir", optional: "last id",
		summary:  "Verify a repair and restore the original bytes in a new directory.",
		input:    originalInput + "\n  After fix, use --last or --id alone from the same working directory.\n  Both files must still match. Undo dependent revisions first.\n  One undo restores the whole batch, including all selected repairs.\n  Restoration saves a new working.json and preserves the revision.",
		examples: "./ehbom undo --last\n./ehbom history\n./ehbom undo --id ID\n./ehbom undo testdata/bom.json --bundle result --out-dir restored\ncmp testdata/bom.json restored/working.json",
		exits:    repairExits,
	},
	{
		name: "compare", args: "LEFT RIGHT",
		summary:  "Compare two full validation reports for the same input and scope.",
		input:    "LEFT, RIGHT   Full JSON reports from --details or an apply bundle.\n  Use matching source bytes and settings. Summary JSON is insufficient.",
		examples: "./ehbom reassess testdata/bom.json --bundle result --details verified.json\n./ehbom compare result/after.json verified.json",
		exits:    "0 MATCH   1 DIFFERENT   2 Usage or file error   3 NOT_COMPARABLE\n  4 Size limit or execution error",
	},
	{
		name: "report", args: "REPORT", required: "out", optional: "include-details",
		summary:  "Turn a saved assessment into an offline HTML report.",
		input:    "REPORT   Summary JSON from --json or a full report from --details.\n  By default the HTML shows a summary. Keep detailed reports private.",
		examples: "./ehbom validate testdata/author.json --json > summary.json\n./ehbom report summary.json --out review.html\n./ehbom report result/after.json --out internal.html --include-details",
		exits:    "0 Report written   2 Invalid input, usage or file error   4 Size limit",
	},
	{
		name:     "capabilities",
		summary:  "List supported formats, profiles, repair methods and limits.",
		examples: "./ehbom capabilities --json",
		exits:    "0 Capabilities displayed   2 Usage or output error",
	},
	{
		name: "version", summary: "Show the CLI version and optionally the contract version.",
		examples: "./ehbom version\n./ehbom version --json",
		exits:    "0 Version displayed   2 Usage or output error",
	},
}

func lookup(name string) (commandSpec, bool) {
	for _, spec := range commands {
		if spec.name == name {
			return spec, true
		}
	}
	return commandSpec{}, false
}

func helpText(name string) string {
	var b strings.Builder
	spec, ok := lookup(name)
	if !ok {
		b.WriteString("ehbom  ·  Offline SBOM validation and repair\n\nUsage\n  ehbom COMMAND [OPTIONS]\n  ehbom help COMMAND\n\nCommands\n")
		for _, cmd := range commands {
			fmt.Fprintf(&b, "  %-13s%s\n", cmd.name, cmd.summary)
		}
		b.WriteString("\nTry It\n  ./ehbom inspect testdata/author.json\n  ./ehbom validate testdata/author.json --profile all\n  ./ehbom fix testdata/author.json --interactive\n  ./ehbom history\n  ./ehbom undo --last\n\nUse ehbom COMMAND --help for inputs, flags, examples and exit codes.\n")
		return b.String()
	}
	fmt.Fprintf(&b, "%s\n\nUsage\n  ehbom %s", spec.summary, spec.name)
	if spec.args != "" {
		fmt.Fprintf(&b, " %s", spec.args)
	}
	for _, key := range strings.Fields(spec.required) {
		if key == "accept-plan" {
			b.WriteString(" \\\n   ")
		}
		fmt.Fprintf(&b, " %s", flags[key].label(key))
	}
	b.WriteString(" [OPTIONS]\n")
	if name == "undo" {
		b.WriteString("  ehbom undo --last [--json]\n  ehbom undo --id ID [--json]\n")
	}
	if spec.input != "" {
		fmt.Fprintf(&b, "\nInput\n  %s\n", spec.input)
	}
	printFlags := func(header, names string) {
		fmt.Fprintf(&b, "\n%s\n", header)
		for _, key := range strings.Fields(names) {
			f := flags[key]
			if name == "fix" && key == "profile" {
				f.description = strings.Replace(f.description, "format (default), cisa, bsi, cra or all", "format, cisa, bsi, cra or all (default)", 1)
			}
			fmt.Fprintf(&b, "  %-24s%s\n", f.label(key), strings.ReplaceAll(f.description, "\n", "\n                          "))
		}
	}
	if spec.required != "" {
		title := "Required Options"
		if name == "undo" {
			title = "Required with ORIGINAL only"
		}
		printFlags(title, spec.required)
	}
	opts := spec.optional
	if name != "fix" {
		opts += " json"
	}
	printFlags("Options", opts)
	b.WriteString("  -h, --help              Show this help and exit.\n")
	fmt.Fprintf(&b, "\nExamples\n  %s\n\nExit Codes\n  %s\n", strings.ReplaceAll(spec.examples, "\n", "\n  "), spec.exits)
	return b.String()
}
