package whitebox

import (
	"os"
	"path/filepath"
	"testing"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func audit(t *testing.T, files map[string]string) map[string]Finding {
	t.Helper()
	dir := t.TempDir()
	for n, b := range files {
		write(t, dir, n, b)
	}
	fs, err := Audit(dir, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Finding{}
	for _, f := range fs {
		by[f.Method] = f
	}
	return by
}

func TestFlagsMissingAuthorization(t *testing.T) {
	by := audit(t, map[string]string{
		"MemberController.php": `<?php
class MemberController {
    // reads another member by id with no check -> BOLA lead (medium)
    public function show($id) {
        $m = Member::findOrFail($id);
        return response()->json($m);
    }
    // writes with a param and no check -> high
    public function update(Request $request, $id) {
        $m = Member::find($id);
        $m->update($request->all());
        return $m;
    }
    // route-model binding, no check -> medium
    public function statement(Member $member) {
        return $member->statement();
    }
}`,
	})
	if f, ok := by["show"]; !ok || f.Severity != "medium" {
		t.Errorf("show: %+v", f)
	}
	if f, ok := by["update"]; !ok || f.Severity != "high" {
		t.Errorf("update: %+v", f)
	}
	if f, ok := by["statement"]; !ok || f.Severity != "medium" {
		t.Errorf("statement: %+v", f)
	}
}

func TestCleanCodeNotFlagged(t *testing.T) {
	by := audit(t, map[string]string{
		"SafeController.php": `<?php
class SafeController {
    public function show($id) {
        $this->authorize('view', Member::class);
        return Member::findOrFail($id);
    }
    public function statement($id) {
        return auth()->user()->members()->where('tenant_id', tenant()->id)->findOrFail($id);
    }
    public function update(Request $request, $id) {
        $this->authorize('update', Member::find($id));
        return Member::find($id)->update($request->all());
    }
}`,
	})
	if len(by) != 0 {
		t.Errorf("clean controller produced findings: %v", by)
	}
}

func TestConstructorGuardProtectsAllMethods(t *testing.T) {
	by := audit(t, map[string]string{
		"GuardedController.php": `<?php
class GuardedController {
    public function __construct() {
        $this->authorizeResource(Member::class, 'member');
    }
    public function show($id) {
        return Member::findOrFail($id);
    }
}`,
	})
	if len(by) != 0 {
		t.Errorf("constructor-guarded controller produced findings: %v", by)
	}
}

// A comment that merely mentions authorization must not count as a check.
func TestCommentDoesNotCountAsAuthorization(t *testing.T) {
	by := audit(t, map[string]string{
		"TrapController.php": `<?php
class TrapController {
    public function show($id) {
        // TODO: authorize() this properly later
        return Member::findOrFail($id);
    }
}`,
	})
	if _, ok := by["show"]; !ok {
		t.Error("a commented-out authorize() wrongly cleared the finding")
	}
}

func TestRouteMiddlewareSuppressesGuardedEndpoints(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "MemberController.php", `<?php
class MemberController {
    public function show($id) { return Member::findOrFail($id); }
    public function update(Request $r, $id) { return Member::find($id)->update($r->all()); }
}`)
	routes := []byte(`[
	  {"method":"GET","uri":"api/members/{id}","action":"App\\Http\\Controllers\\Api\\MemberController@show","middleware":["api","auth:sanctum","permission:members.view"]},
	  {"method":"PUT","uri":"api/members/{id}","action":"App\\Http\\Controllers\\Api\\MemberController@update","middleware":["api","auth:sanctum"]}
	]`)
	fs, err := Audit(dir, routes, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range fs {
		if f.Method == "show" {
			t.Error("show is guarded by permission middleware but was still flagged")
		}
	}
	// update has only auth (authentication, not authorization) -> still flagged
	found := false
	for _, f := range fs {
		if f.Method == "update" {
			found = true
		}
	}
	if !found {
		t.Error("update has no authorization middleware and should still be flagged")
	}
}

// A custom authorization helper (not Laravel's authorize()) must still count.
func TestCustomAuthorizeHelperRecognized(t *testing.T) {
	by := audit(t, map[string]string{
		"MemberController.php": `<?php
class MemberController {
    public function update(UpdateMemberRequest $request, Member $member) {
        $this->authorizeMemberAccess($member->id);
        return $this->service->update($member->id, $request->validated());
    }
}`,
	})
	if _, ok := by["update"]; ok {
		t.Error("a custom authorizeMemberAccess() helper was not recognized as an authorization check")
	}
}
