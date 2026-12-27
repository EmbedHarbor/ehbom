package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

const privateHelpArg = "private-help-token"

func runHelpCase(t *testing.T, args ...string) (int, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	rc := Run(context.Background(), args, strings.NewReader(privateHelpArg), &stdout, &stderr)
	if strings.Contains(stdout.String()+stderr.String(), privateHelpArg) {
		t.Fatal("help or usage output echoed private input")
	}
	return rc, stdout.String(), stderr.String()
}

func TestTopLevelHelp(t *testing.T) {
	for _, args := range [][]string{nil, {"help"}, {"--help"}, {"-h"}} {
		rc, out, err := runHelpCase(t, args...)
		if rc != 0 || err != "" {
			t.Fatalf("top-level help should succeed on stdout, exit %d", rc)
		}
		for _, name := range []string{"ehbom", "inspect", "validate", "plan", "apply", "undo"} {
			if !strings.Contains(out, name) {
				t.Errorf("top-level help omitted %s", name)
			}
		}
	}
}

func TestDetailedCommandHelp(t *testing.T) {
	for _, name := range []string{"version", "capabilities", "inspect", "validate", "plan", "preview", "apply", "reassess", "fix", "history", "undo", "compare", "report"} {
		t.Run(name, func(t *testing.T) {
			for _, args := range [][]string{{"help", name}, {name, "--help"}, {name, "-h"}} {
				rc, out, err := runHelpCase(t, args...)
				if rc != 0 || err != "" {
					t.Fatalf("%v should return help on stdout, exit %d", args, rc)
				}
				lower := strings.ToLower(out)
				if !strings.Contains(lower, "usage") || !strings.Contains(lower, "example") || strings.Count(lower, "ehbom "+name) < 2 {
					t.Errorf("%v needs command-specific usage and an invocation example", args)
				}
				if name == "inspect" || name == "validate" {
					for _, text := range []string{"testdata/author.json", "--profile", "--strict", "--details"} {
						if !strings.Contains(out, text) {
							t.Errorf("%v omitted %s", args, text)
						}
					}
				}
			}
		})
	}
}

func TestInspectHelpIncludesSPDX3Example(t *testing.T) {
	rc, out, err := runHelpCase(t, "inspect", "--help")
	if rc != 0 || err != "" {
		t.Fatalf("inspect --help failed: exit %d, stderr %q", rc, err)
	}
	if !strings.Contains(out, "./ehbom inspect testdata/spdx3.json") {
		t.Errorf("inspect --help omitted SPDX 3.0.1 example:\n%s", out)
	}
}

func TestCommandUsageErrors(t *testing.T) {
	privatePath := "/tmp/" + privateHelpArg + ".json"
	for _, tc := range []struct {
		args    []string
		reasons []string
	}{
		{[]string{"inspect"}, []string{"missing", "need", "require", "expect", "provide"}},
		{[]string{"validate"}, []string{"missing", "need", "require", "expect", "provide"}},
		{[]string{"plan", privatePath}, []string{"--facts"}},
		{[]string{"apply", privatePath}, []string{"--facts"}},
		{[]string{"reassess", privatePath}, []string{"--bundle"}},
		{[]string{"undo", privatePath}, []string{"--bundle"}},
		{[]string{"report", privatePath}, []string{"--out"}},
		{[]string{"inspect", privatePath, "--profile"}, []string{"value", "argument"}},
		{[]string{"validate", privatePath, "--" + privateHelpArg}, []string{"unknown", "invalid", "unsupported", "unrecognized", "not supported", "not allowed"}},
	} {
		t.Run(tc.args[0], func(t *testing.T) {
			rc, out, err := runHelpCase(t, tc.args...)
			lower := strings.ToLower(err)
			if rc != 2 || out != "" || !strings.Contains(lower, "usage") || !strings.Contains(lower, "ehbom "+tc.args[0]) {
				t.Fatalf("expected command usage on stderr with exit 2, got exit %d", rc)
			}
			explained := false
			for _, reason := range tc.reasons {
				explained = explained || strings.Contains(lower, reason)
			}
			if !explained {
				t.Error("usage error did not explain the missing argument or invalid option")
			}
		})
	}
}

func TestUsageJSONStaysMachineReadable(t *testing.T) {
	for _, args := range [][]string{
		{"inspect", "--json"},
		{"validate", "--json"},
		{"--json", "validate"},
		{"plan", privateHelpArg, "--json"},
		{"validate", privateHelpArg, "--" + privateHelpArg, "--json"},
		{privateHelpArg, "--json"},
	} {
		rc, out, err := runHelpCase(t, args...)
		var result map[string]any
		if rc != 2 || err != "" || json.Unmarshal([]byte(out), &result) != nil {
			t.Fatalf("expected exactly one JSON error on stdout with exit 2, got exit %d", rc)
		}
		if result["kind"] != "error" || result["code"] != "USAGE" || result["exitCode"] != float64(2) || len(result) != 3 {
			t.Fatal("usage error changed the machine-readable contract")
		}
	}
}

func TestHelpAndOptionBoundaries(t *testing.T) {
	for _, tc := range []struct {
		args []string
		hint string
	}{
		{[]string{"validate", "-", "--profile", "other"}, "unknown profile"},
		{[]string{"validate", "-", "--strict"}, "--profile cisa"},
		{[]string{"inspect", "-", "--strict", "--lock", privateHelpArg}, "--lock"},
		{[]string{"validate", "-", "--strict=yes"}, "does not take a value"},
		{[]string{"validate", "-", "--details", privateHelpArg, "--details", privateHelpArg}, "once"},
		{[]string{"compare", privateHelpArg}, "RIGHT"},
		{[]string{"help", privateHelpArg}, "unknown command"},
		{[]string{"help", "validate", "inspect"}, "one command"},
		{[]string{"inspect", "--", "--help", privateHelpArg}, "too many"},
	} {
		rc, out, err := runHelpCase(t, tc.args...)
		if rc != 2 || out != "" || !strings.Contains(err, tc.hint) {
			t.Fatalf("expected usage hint %q, exit %d", tc.hint, rc)
		}
	}
	rc, out, err := runHelpCase(t, "apply", privateHelpArg, "--facts", privateHelpArg, "--help")
	if rc != 0 || err != "" || !strings.Contains(out, "--accept-plan") {
		t.Fatal("help should take precedence over execution")
	}
}
