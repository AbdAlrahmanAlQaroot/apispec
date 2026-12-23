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

// clauseCases are the routes of testdata/auth_middleware_clauses_gin. After a
// statement whose clause declares `mw` the name is the outer variable, so the
// route keeps its guard; inside it the name is the clause's own and nothing is
// known of it. A `=` range clause writes the outer variable instead.
var clauseCases = []reassignedCase{
	{"/rv-after", "GET", true}, {"/rv-in", "GET", false}, {"/ro-in", "GET", false},
	{"/ri-after", "GET", true}, {"/ri-in", "GET", false},
	{"/rk-after", "GET", true},
	{"/rn-after", "GET", true},
	{"/rc-after", "GET", true}, {"/rc-in", "GET", false},
	{"/re-after", "GET", false}, {"/re-in", "GET", false},
	{"/ts-after", "GET", true}, {"/ts-in", "GET", false},
	{"/sel-after", "GET", true}, {"/sel-in", "GET", false},
	{"/if-after", "GET", true}, {"/if-in", "GET", false},
}

// An element of a range may be a guard (the loop had security in v0.5.17), so
// the variable is in the default warning, not only the verbose list. A type
// switch binding and a received value are listed quietly, like a copy.
var clauseReported = map[string]string{
	"/rv-in": "mw", "/ro-in": "mw", "/ri-in": "mw", "/rc-in": "mw",
	"/re-in": "mw", "/re-after": "mw",
}

// TestTestdata_AuthMiddlewareClauses locks in the clause forms of #993: a
// declaration in a range clause, type switch, select case or if initializer
// ends with the statement.
func TestTestdata_AuthMiddlewareClauses(t *testing.T) {
	out, unresolved, _ := generateReassignedRefs(t, "auth_middleware_clauses_gin", spec.DefaultGinConfig())
	checkReassigned(t, out, clauseCases)
	checkReported(t, "auth_middleware_clauses_gin", unresolved, clauseReported)
}

// A mapping that names only the package maps jwtAuth like the default config
// does, and must not decide a variable that holds a clause's element.
func TestTestdata_AuthMiddlewareClausesPackageMapping(t *testing.T) {
	for _, public := range []bool{false, true} {
		cfg := spec.DefaultGinConfig()
		m := spec.SecurityMapping{PkgRegex: `^auth-middleware-clauses-gin$`, Public: public}
		if !public {
			m.Schemes = []spec.SecurityRequirement{{"bearerAuth": {}}}
		}
		cfg.SecurityMappings = append(cfg.SecurityMappings, m)
		out, unresolved, _ := generateReassignedRefs(t, "auth_middleware_clauses_gin", cfg)
		for _, c := range clauseCases {
			op := opFor(out.Paths[c.path], "GET")
			if op == nil {
				t.Errorf("public=%v GET %s missing", public, c.path)
				continue
			}
			// The if initializer's own value is a known call, which a mapping on
			// its package decides: it is not an undecided variable.
			if !c.bearer && c.path != "/if-in" && op.Security != nil {
				t.Errorf("public=%v GET %s: a package-only mapping decided an undecided variable: %v", public, c.path, op.Security)
			}
		}
		if !public {
			for _, path := range []string{"/rv-after", "/ts-after", "/if-after", "/sel-after", "/rn-after"} {
				if op := opFor(out.Paths[path], "GET"); op == nil || !onlyBearer(op.Security) {
					t.Errorf("GET %s: want the outer variable's bearerAuth, got %v", path, op)
				}
			}
		}
		_ = unresolved
	}
}
