// Copyright 2026 Ehab Terra
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package generator

import (
	"testing"

	"github.com/ehabterra/apispec/spec"
)

// TestTestdata_AuthMiddlewareScopes locks in #993: which variable a name stands
// for where a route is registered.
//
//   - a parameter named like a package function is not that function;
//   - a method's `var mw = jwtAuth()` is a write like a function's, so a
//     conditional write after it leaves the variable undecided, and reported;
//   - writes to a same-named variable of an inner block are not the outer one's;
//   - a write whose value cannot be read leaves the variable undecided, and a
//     mapping that only names a package must not decide it.
func TestTestdata_AuthMiddlewareScopes(t *testing.T) {
	out, unresolved, _ := generateReassignedRefs(t, "auth_middleware_scopes_gin", spec.DefaultGinConfig())
	checkReassigned(t, out, []reassignedCase{
		{"/ref", "GET", true},
		{"/func-var", "GET", false},
		{"/method-var", "GET", false},
		{"/method-single", "GET", true},
		{"/shadow", "GET", true},
		{"/param", "GET", false},
		{"/copy", "GET", false},
		{"/copy-after", "GET", false},
		{"/same-alternatives", "GET", true},
		{"/var-unset-shadow", "GET", true},
		{"/method-var-unset-shadow", "GET", true},
		{"/range-outer", "GET", true},
		{"/range-inner", "GET", false},
		{"/literal", "GET", false},
	})
	// The two with a guard among their values are reported as auth, and so is the
	// range element, which a list of guards may hold; the copy and the parameter
	// hold nothing readable, so they are listed quietly instead.
	checkReported(t, "auth_middleware_scopes_gin", unresolved, map[string]string{
		"/func-var": "mw", "/method-var": "mw", "/range-inner": "mw",
	})
}

// A mapping that names only the package must not decide a variable whose value
// cannot be read, `public: true` included: that would document a route that may
// need a login as open.
func TestTestdata_AuthMiddlewareScopesPackageMapping(t *testing.T) {
	for _, public := range []bool{false, true} {
		cfg := spec.DefaultGinConfig()
		m := spec.SecurityMapping{PkgRegex: `^auth-middleware-scopes-gin$`, Public: public}
		if !public {
			m.Schemes = []spec.SecurityRequirement{{"bearerAuth": {}}}
		}
		cfg.SecurityMappings = append(cfg.SecurityMappings, m)
		out, _, _ := generateReassignedRefs(t, "auth_middleware_scopes_gin", cfg)
		for _, path := range []string{"/copy", "/param", "/range-inner"} {
			if op := opFor(out.Paths[path], "GET"); op == nil || op.Security != nil {
				t.Errorf("public=%v GET %s: a package-only mapping decided an unreadable variable: %v", public, path, op.Security)
			}
		}
	}
}

// Two middleware documenting the same alternatives in a different order agree:
// `A OR B` and `B OR A` are one answer, so the variable keeps it.
func TestTestdata_AuthMiddlewareScopesAlternativesOrder(t *testing.T) {
	cfg := spec.DefaultGinConfig()
	cfg.SecurityMappings = append([]spec.SecurityMapping{
		{FunctionNameRegex: `^jwtAuth$`, SchemesAnyOf: [][]spec.SecurityRequirement{{{"bearerAuth": {}}}, {{"apiKeyAuth": {}}}}},
		{FunctionNameRegex: `^jwtAuth2$`, SchemesAnyOf: [][]spec.SecurityRequirement{{{"apiKeyAuth": {}}}, {{"bearerAuth": {}}}}},
	}, cfg.SecurityMappings...)
	out, unresolved, _ := generateReassignedRefs(t, "auth_middleware_scopes_gin", cfg)
	op := opFor(out.Paths["/same-alternatives"], "GET")
	if op == nil || op.Security == nil || len(*op.Security) != 2 {
		t.Fatalf("GET /same-alternatives: want bearerAuth OR apiKeyAuth, got %v", op)
	}
	// Its two values agree, so it is not among those reported.
	checkReported(t, "auth_middleware_scopes_gin", unresolved, map[string]string{
		"/func-var": "mw", "/method-var": "mw", "/range-inner": "mw",
	})
}

// A func literal in a variable is a known value, written in this package, so a
// mapping on the package applies to it as it did to the same literal passed
// directly.
func TestTestdata_AuthMiddlewareScopesLiteralKeepsPackageMapping(t *testing.T) {
	cfg := spec.DefaultGinConfig()
	cfg.SecurityMappings = append(cfg.SecurityMappings, spec.SecurityMapping{
		PkgRegex: `^auth-middleware-scopes-gin$`, Schemes: []spec.SecurityRequirement{{"bearerAuth": {}}},
	})
	out, _, _ := generateReassignedRefs(t, "auth_middleware_scopes_gin", cfg)
	if op := opFor(out.Paths["/literal"], "GET"); op == nil || !onlyBearer(op.Security) {
		t.Errorf("GET /literal: want the package mapping's bearerAuth, got %v", op)
	}
}
