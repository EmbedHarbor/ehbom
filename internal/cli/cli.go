// Package cli is the only command-line adapter. The engine owns the decisions.
package cli

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"

	"github.com/embedharbor/ehbom/internal/bundle"
	c "github.com/embedharbor/ehbom/pkg/contract"
	"github.com/embedharbor/ehbom/pkg/engine"
)

var usage = errors.New("USAGE")

type options struct {
	command  string
	pos      []string
	values   map[string]string
	profiles []string
}

func parse(args []string) (options, error) {
	var o options
	o.command = args[0]
	o.values = map[string]string{}
	spec, ok := lookup(o.command)
	if !ok {
		return o, errors.New("unknown command. Run ./ehbom help to list commands.")
	}
	allowed := strings.Fields(spec.required + " " + spec.optional + " json")
	for i := 1; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			o.pos = append(o.pos, args[i+1:]...)
			break
		}
		if a == "-" || !strings.HasPrefix(a, "-") {
			o.pos = append(o.pos, a)
			continue
		}
		key, v, inline := strings.Cut(strings.TrimPrefix(a, "--"), "=")
		if !strings.HasPrefix(a, "--") || !slices.Contains(allowed, key) {
			return o, fmt.Errorf("unknown option at argument %d after %s. See the options below.", i, spec.name)
		}
		if _, exists := o.values[key]; exists && key != "profile" {
			return o, fmt.Errorf("--%s can only be specified once.", key)
		}
		flag := flags[key]
		if flag.value == "" {
			if inline {
				return o, fmt.Errorf("--%s does not take a value.", key)
			}
			v = "yes"
		} else {
			if !inline {
				i++
				if i < len(args) && !strings.HasPrefix(args[i], "--") {
					v = args[i]
				}
			}
			if v == "" || v == "-" {
				return o, fmt.Errorf("missing value for --%s. Expected %s.", key, flag.value)
			}
		}
		o.values[key] = v
		if key == "profile" {
			o.profiles = append(o.profiles, v)
		}
	}
	if o.command == "fix" && o.values["json"] != "" {
		return o, errors.New("interactive fix requires terminal output. Use plan, preview and apply for JSON automation.")
	}
	if o.managedUndo() {
		if len(o.pos) != 0 || o.values["bundle"] != "" || o.values["out-dir"] != "" || (o.values["last"] != "" && o.values["id"] != "") {
			return o, errors.New("use undo --last or undo --id ID alone, or specify ORIGINAL with --bundle and --out-dir.")
		}
		return o, nil
	}
	names := strings.Fields(spec.args)
	if len(o.pos) < len(names) {
		if o.command == "inspect" || o.command == "validate" {
			return o, fmt.Errorf("missing FILE. Try ./ehbom %s testdata/author.json", spec.name)
		}
		return o, fmt.Errorf("missing required argument %s.", names[len(o.pos)])
	}
	if len(o.pos) > len(names) {
		return o, errors.New("too many arguments. Check the command syntax below.")
	}
	if o.command != "inspect" && o.command != "validate" && slices.Contains(o.pos, "-") {
		return o, errors.New("this command requires files on disk. Standard input is supported by inspect and validate.")
	}
	var missing []string
	for _, key := range strings.Fields(spec.required) {
		if o.values[key] == "" {
			missing = append(missing, "--"+key)
		}
	}
	if len(missing) == 1 {
		return o, fmt.Errorf("missing required option %s.", missing[0])
	}
	if len(missing) > 1 {
		return o, fmt.Errorf("missing required options %s.", strings.Join(missing, ", "))
	}
	if o.values["lock"] != "" && (len(o.profiles) > 0 || o.values["strict"] != "" || o.values["detached-signature"] != "") {
		return o, errors.New("--lock already fixes the settings. Omit --profile, --strict and --detached-signature.")
	}
	return o, nil
}

func (o options) managedUndo() bool {
	return o.command == "undo" && (o.values["last"] != "" || o.values["id"] != "")
}

func (o options) read(path string, limit int) ([]byte, error) { return bundle.File(path, limit) }
func (o options) scope(raw []byte) (c.Scope, error) {
	if path := o.values["lock"]; path != "" {
		b, err := o.read(path, 65536)
		if err != nil {
			return c.Scope{}, err
		}
		var lock c.Lock
		if c.Decode(b, &lock) != nil || engine.CheckLock(raw, lock) != nil {
			return c.Scope{}, engine.ErrLock
		}
		return lock.Scope, nil
	}
	return c.Selection(o.profiles, o.values["strict"] != "", o.values["detached-signature"] != "")
}
func writeJSON(path string, v any) error {
	if path == "" {
		return nil
	}
	data, err := c.Encode(v)
	if err != nil {
		return err
	}
	return bundle.Save(path, data)
}
func Run(ctx context.Context, args []string, in io.Reader, out, stderr io.Writer) (rc int) {
	jsonMode := false
	wantHelp := false
	for _, v := range args {
		if v == "--" {
			break
		}
		if v == "--help" || v == "-h" {
			wantHelp = true
		}
		if v == "--json" {
			jsonMode = true
		}
	}
	emit := func(v any, code int) int {
		b, e := c.Encode(v)
		if e != nil {
			return 4
		}
		if _, err := out.Write(b); err != nil {
			return 2
		}
		return code
	}
	fail := func(code int, reason string) int {
		if jsonMode {
			return emit(c.Object{"kind": "error", "code": reason, "exitCode": code}, code)
		}
		fmt.Fprintln(stderr, "ehbom:", reason)
		return code
	}
	defer func() {
		if recover() != nil {
			rc = fail(4, "ENGINE_ERROR")
		}
	}()
	showUsage := func(name, reason, code string) int {
		if jsonMode {
			return fail(2, code)
		}
		fmt.Fprintf(stderr, "ehbom: %s\n\n%s", reason, helpText(name))
		return 2
	}
	if len(args) == 0 || args[0] == "help" || wantHelp {
		var name string
		if len(args) > 0 {
			switch args[0] {
			case "help", "--help", "-h":
				if len(args) > 2 {
					return showUsage("", "help accepts one command name.", "USAGE")
				}
				if len(args) == 2 && args[1] != "--help" && args[1] != "-h" {
					name = args[1]
				}
			default:
				name = args[0]
			}
		}
		if _, ok := lookup(name); name != "" && !ok {
			return showUsage("", "unknown command. Choose a command below.", "USAGE")
		}
		if _, e := io.WriteString(out, helpText(name)); e != nil {
			return 2
		}
		return 0
	}
	o, e := parse(args)
	if e != nil {
		return showUsage(o.command, e.Error(), "USAGE")
	}
	result, code, err := o.execute(ctx, in, out)
	if err != nil {
		if errors.Is(err, context.Canceled) && o.command == "fix" {
			return fail(130, "Interrupted. No files changed.")
		}
		if reason, ok := err.(workflowError); ok {
			if jsonMode {
				return fail(code, reason.key)
			}
			return fail(code, reason.message)
		}
		switch {
		case errors.Is(err, bundle.ErrIO), errors.Is(err, bundle.ErrCommitted):
			return fail(2, err.Error())
		case errors.Is(err, bundle.ErrSize), errors.Is(err, engine.ErrRun):
			return fail(4, err.Error())
		case errors.Is(err, engine.ErrLock):
			return fail(3, "LOCK_MISMATCH")
		case err.Error() == "UNKNOWN_PROFILE":
			return showUsage(o.command, "unknown profile. Choose format, cisa, bsi, cra or all.", "INVALID_REQUEST")
		case err.Error() == "STRICT_REQUIRES_CISA":
			return showUsage(o.command, "--strict requires --profile cisa or --profile all.", "INVALID_REQUEST")
		case errors.Is(err, usage), errors.Is(err, c.ErrInvalid):
			return fail(2, "INVALID_REQUEST")
		case errors.Is(err, engine.ErrSource) && o.command != "plan" && o.command != "apply" && o.command != "fix":
			return fail(1, "PROTECTED_INPUT")
		}
		if code == 5 {
			switch err {
			case engine.ErrApproval, engine.ErrPlan, engine.ErrVerification, engine.ErrSource, engine.ErrBundle:
				return fail(code, err.Error())
			}
			return fail(code, "REPAIR_BLOCKED")
		}
		if code == 0 {
			code = 2
		}
		return fail(code, "INVALID_REQUEST")
	}
	if result == nil {
		return code
	}
	if r, ok := result.(c.Report); ok {
		if !jsonMode {
			if err := terminal(out, r); err != nil {
				return 2
			}
			return code
		}
		result = engine.Summary(r)
	}
	if !jsonMode && o.command == "version" {
		if _, e := fmt.Fprintln(out, "ehbom", engine.Version); e != nil {
			return 2
		}
		return 0
	}
	return emit(result, code)
}
func (o options) execute(ctx context.Context, in io.Reader, out io.Writer) (any, int, error) {
	flags := o.values
	if o.command == "history" || o.managedUndo() {
		return o.history(ctx, out)
	}
	switch o.command {
	case "version":
		return c.Object{"name": "ehbom", "version": engine.Version, "contractVersion": c.Version}, 0, nil
	case "capabilities":
		return engine.Capabilities(), 0, nil
	case "compare":
		var reports [2]c.Report
		for i, p := range o.pos {
			data, e := o.read(p, c.MaxRecord)
			if e != nil {
				return nil, 2, e
			}
			if c.Decode(data, &reports[i]) != nil {
				return engine.Comparison{Status: "NOT_COMPARABLE", Fields: []string{"contract"}, Exit: 3}, 3, nil
			}
		}
		v := engine.Compare(reports[0], reports[1])
		return v, v.Exit, nil
	case "report":
		b, e := o.read(o.pos[0], c.MaxRecord)
		if e != nil {
			return nil, 2, e
		}
		return render(b, flags["out"], flags["include-details"] != "")
	case "preview":
		data, e := o.read(o.pos[0], c.MaxRecord)
		if e != nil {
			return nil, 2, e
		}
		p, e := engine.Preview(data)
		if e != nil {
			return nil, 5, e
		}
		return c.Object{"kind": "preview", "approvalSha256": c.Digest(data), "plan": p}, 0, nil
	}
	var raw []byte
	var err error
	path := o.pos[0]
	if path == "-" {
		if o.command != "validate" && o.command != "inspect" {
			return nil, 2, usage
		}
		raw, err = bundle.Read(in, c.MaxSource)
	} else {
		raw, err = o.read(path, c.MaxSource)
	}
	if err != nil {
		return nil, 2, err
	}
	if ctx.Err() != nil {
		return nil, 4, engine.ErrRun
	}
	if o.command == "review" || o.command == "revalidate" || o.command == "diff" || o.command == "validate" && (slices.Contains(o.profiles, "quality") || flags["inventory-scope"] != "" || flags["scope-evidence"] != "" || flags["policy"] != "") {
		return o.delivery(ctx, raw, out)
	}
	switch o.command {
	case "fix":
		return o.fix(ctx, raw, in, out)
	case "validate", "inspect":
		s, e := o.scope(raw)
		if e != nil {
			return nil, 2, e
		}
		eval := engine.Validate
		if o.command == "inspect" {
			eval = engine.Inspect
		}
		report, e := eval(ctx, raw, s)
		if e != nil {
			return nil, 4, e
		}
		if e = writeJSON(flags["details"], report); e != nil {
			return nil, 2, e
		}
		if e = writeJSON(flags["export-lock"], report.Run); e != nil {
			return nil, 2, e
		}
		if o.command == "inspect" && flags["json"] == "" {
			if e = overview(out, raw, report); e != nil {
				return nil, 2, bundle.ErrIO
			}
		}
		return report, report.Exit, nil
	case "plan":
		s, e := o.scope(raw)
		if e != nil {
			return nil, 2, e
		}
		facts, e := o.read(flags["facts"], c.MaxFacts)
		if e != nil {
			return nil, 2, e
		}
		p, e := engine.Plan(ctx, raw, facts, s)
		if e != nil {
			return nil, 5, e
		}
		if e = writeJSON(flags["out"], p); e != nil {
			return nil, 2, e
		}
		return c.Object{"kind": "plan-created", "reviewRequired": true}, 0, nil
	}
	var files engine.Bundle
	if o.command == "apply" {
		facts, e := o.read(flags["facts"], c.MaxFacts)
		if e != nil {
			return nil, 2, e
		}
		plan, e := o.read(flags["plan"], c.MaxRecord)
		if e != nil {
			return nil, 2, e
		}
		files, err = engine.Apply(ctx, raw, facts, plan, flags["accept-plan"])
	} else {
		group, e := bundle.Load(flags["bundle"])
		if e != nil {
			return nil, 2, e
		}
		if o.command == "reassess" {
			r, e := engine.VerifyBundle(ctx, raw, group)
			if e != nil {
				return nil, 5, e
			}
			if e = writeJSON(flags["details"], r); e != nil {
				return nil, 2, e
			}
			return r, r.Exit, nil
		}
		files, err = engine.Undo(ctx, raw, group)
	}
	if err != nil {
		return nil, 5, err
	}
	check, e := o.read(path, c.MaxSource)
	if e != nil || !bytes.Equal(check, raw) {
		return nil, 5, engine.ErrPlan
	}
	if ctx.Err() != nil {
		return nil, 4, engine.ErrRun
	}
	var rec c.Receipt
	if c.Decode(files["receipt.json"], &rec) != nil {
		return nil, 4, engine.ErrRun
	}
	if err = bundle.SaveBundle(flags["out-dir"], files); err != nil {
		return nil, 2, err
	}
	return c.Object{"kind": "receipt-summary", "action": rec.Action, "outcome": rec.Outcome, "gate": rec.Gate}, 0, nil
}
