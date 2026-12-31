// Package engine implements the offline SBOM workflow. It never publishes
// files, sends data to a server or accepts patches from callers.
package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/embedharbor/ehbom/internal/format"
	"github.com/embedharbor/ehbom/internal/profile"
	"github.com/embedharbor/ehbom/internal/repair"
	c "github.com/embedharbor/ehbom/pkg/contract"
)

type object = c.Object

const Version = "0.1.1"
const limits = "bytes=20000000,items=20000,components=20000,dependencies=100000,tokens=700000,depth=100,string=1000000,key=1024,number=256,findings=100"

var (
	ErrLock         = errors.New("LOCK_MISMATCH")
	ErrSource       = errors.New("PROTECTED_INPUT")
	ErrRun          = errors.New("INCOMPLETE")
	ErrPlan         = errors.New("PLAN_MISMATCH")
	ErrVerification = errors.New("REPAIR_NOT_VERIFIED")
	ErrBundle       = errors.New("INVALID_BUNDLE")
	keyPattern      = regexp.MustCompile(`(?i)-----BEGIN [A-Z0-9 -]*PRIVATE KEY-----`)
)

func Capabilities() object {
	return object{"version": Version, "contractVersion": c.Version, "offline": true, "conformance": "CANDIDATE",
		"profiles": []string{"format", "cisa", "bsi", "cra"}, "cyclonedx": []string{"1.4", "1.5", "1.6", "1.7"}, "spdx": []string{"2.3", "3.0.1"},
		"delivery": object{"profileId": profile.DeliveryProfile, "commands": []string{"validate --profile quality", "review", "revalidate", "diff --quality"}, "scopes": []string{"full", "delivery"}, "policies": []string{"supplier", "strict"}, "inputs": []string{"CycloneDX JSON", "SPDX JSON"}},
		"rules":    profile.Identity(), "resources": format.Identity(), "limits": limits, "repairMethods": repair.Methods(), "signing": false}
}
func fingerprint(raw []byte, s c.Scope) c.Lock {
	return c.Lock{Kind: "run-lock", ContractVersion: c.Version, Source: c.Identify(raw), Scope: s, Core: Version, Rules: profile.Identity(), Resources: format.Identity(), Limits: limits}
}
func ValidScope(s c.Scope) bool {
	want, e := c.Selection(s.Profiles, s.Strict, s.DetachedSignature)
	return e == nil && reflect.DeepEqual(want, s)
}
func CheckLock(raw []byte, l c.Lock) error {
	if !ValidScope(l.Scope) {
		return ErrLock
	}
	if l.Parent != "" && !digestPattern.MatchString(l.Parent) {
		return ErrLock
	}
	want := fingerprint(raw, l.Scope)
	want.Parent = l.Parent
	if !reflect.DeepEqual(want, l) {
		return ErrLock
	}
	return nil
}

func objectOf(v any) object { o, _ := v.(object); return o }
func array(v any) []any     { a, _ := v.([]any); return a }
func str(v any) string      { s, _ := v.(string); return s }
func hasSecret(v any) bool {
	switch x := v.(type) {
	case string:
		return keyPattern.MatchString(x)
	case object:
		for k, a := range x {
			if keyPattern.MatchString(k) || hasSecret(a) {
				return true
			}
		}
	case []any:
		for _, a := range x {
			if hasSecret(a) {
				return true
			}
		}
	}
	return false
}
func Protected(raw []byte) bool {
	if keyPattern.Match(raw) {
		return true
	}
	if bytes.Contains(raw, []byte{'\\'}) {
		var v any
		d := json.NewDecoder(bytes.NewReader(raw))
		d.UseNumber()
		if d.Decode(&v) == nil {
			return hasSecret(v)
		}
	}
	return false
}
func Validate(ctx context.Context, raw []byte, s c.Scope) (c.Report, error) {
	return evaluate(ctx, raw, s, "validate")
}
func Inspect(ctx context.Context, raw []byte, s c.Scope) (c.Report, error) {
	return evaluate(ctx, raw, s, "inspect")
}
func evaluate(ctx context.Context, raw []byte, s c.Scope, command string) (out c.Report, err error) {
	defer func() {
		if recover() != nil {
			out = c.Report{}
			err = ErrRun
		}
	}()
	if !ValidScope(s) {
		return out, ErrLock
	}
	if len(raw) > c.MaxSource || ctx.Err() != nil {
		return out, ErrRun
	}
	if Protected(raw) {
		return out, ErrSource
	}
	f := format.Validate(raw)
	delete(f, "durationMs")
	if ctx.Err() != nil {
		return out, ErrRun
	}
	assessment, e := profile.Assess(raw, f, s.Profiles, s.Strict)
	if e != nil || ctx.Err() != nil {
		return out, ErrRun
	}
	for _, v := range assessment {
		delete(objectOf(v), "providerDurationMs")
	}
	assessment["format"] = f
	out = c.Report{ContractVersion: c.Version, Kind: "assessment", Command: command, Run: fingerprint(raw, s), Assessment: assessment}
	out.Execution, out.Gate, out.Exit = decision(out)
	return out, nil
}

type finding struct{ Key, Status string }

func rows(a object) []finding {
	var result []finding
	for _, p := range []string{"format", "cisa", "bsi", "cra"} {
		section := objectOf(a[p])
		if p == "format" {
			for k, v := range objectOf(section["checks"]) {
				result = append(result, finding{p + ":" + k, str(v)})
			}
			continue
		}
		q, key := "rules", "id"
		if p == "cisa" {
			q = "requirements"
		} else if p == "bsi" {
			key = "code"
		}
		for _, v := range array(section[q]) {
			r := objectOf(v)
			result = append(result, finding{p + ":" + str(r[key]), str(r["status"])})
		}
	}
	slices.SortFunc(result, func(a, b finding) int { return strings.Compare(a.Key, b.Key) })
	return result
}

func decision(r c.Report) (string, string, int) {
	a := r.Assessment
	f := objectOf(a["format"])
	failed, unsupported, incomplete := false, false, !completeRows(r)
	switch f["status"] {
	case "VALID":
	case "INVALID":
		failed = true
	case "UNSUPPORTED":
		unsupported = true
	default:
		incomplete = true
	}
	if objectOf(f["summary"])["findingsTruncated"] == true {
		incomplete = true
	}
	for _, key := range r.Run.Scope.Profiles {
		if key == "format" {
			continue
		}
		v := objectOf(a[key])
		switch v["status"] {
		case "PASSED", "COMPLETE", "PARTIAL":
		case "FORMAT_REJECTED", "FAILED", "REVIEW_REQUIRED":
			failed = true
		case "NOT_ASSESSED":
			if f["status"] == "VALID" {
				failed = true
			}
		case "UNSUPPORTED":
			if f["status"] == "VALID" {
				unsupported = true
			}
		default:
			incomplete = true
		}
	}
	for _, x := range rows(a) {
		switch x.Status {
		case "FAILED", "REVIEW_REQUIRED":
			failed = true
		case "PASSED", "WARNING", "NOT_APPLICABLE", "NOT_ASSESSED", "NOT_EVALUATED":
		default:
			incomplete = true
		}
	}
	if incomplete {
		return "INCOMPLETE", "HOLD", 4
	}
	if unsupported {
		return "UNSUPPORTED", "HOLD", 3
	}
	if r.Command == "inspect" {
		return "COMPLETE", "NOT_APPLICABLE", 0
	}
	if failed {
		return "COMPLETE", "BLOCK", 1
	}
	return "COMPLETE", "ALLOW", 0
}

// Summary includes no user-provided strings, field values, paths or hashes.
func Summary(r c.Report) object {
	counts := map[string]int{}
	for _, x := range rows(r.Assessment) {
		switch x.Status {
		case "PASSED", "FAILED", "REVIEW_REQUIRED", "NOT_APPLICABLE", "NOT_ASSESSED", "NOT_EVALUATED", "WARNING", "ERROR":
			counts[x.Status]++
		default:
			counts["UNKNOWN"]++
		}
	}
	statuses := object{}
	for _, k := range r.Run.Scope.Profiles {
		st := str(objectOf(r.Assessment[k])["status"])
		switch st {
		case "VALID", "INVALID", "FORMAT_REJECTED", "UNSUPPORTED", "INCOMPLETE", "ENGINE_ERROR", "PARTIAL", "COMPLETE", "NOT_ASSESSED", "ERROR", "PASSED", "FAILED", "REVIEW_REQUIRED":
			statuses[k] = st
		default:
			statuses[k] = "UNKNOWN"
		}
	}
	return object{"kind": "summary", "contractVersion": c.Version, "version": Version, "command": r.Command, "execution": r.Execution, "gate": r.Gate, "exitCode": r.Exit, "profiles": r.Run.Scope.Profiles, "strictEmbeddedSignature": r.Run.Scope.Strict, "statuses": statuses, "checks": counts}
}

func equal(a, b any) bool {
	x, e := json.Marshal(a)
	if e != nil {
		return false
	}
	y, e := json.Marshal(b)
	return e == nil && bytes.Equal(x, y)
}
