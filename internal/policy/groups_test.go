package policy

import "testing"

// A permission allowing an AD/LDAP group must match an identity that belongs to
// that group, and must not match one that does not, regardless of role.
func TestGroupBasedAuthorization(t *testing.T) {
	inGroup := Identity{Name: "ada", Role: "staff", Groups: []string{"finance-admins"}}
	notInGroup := Identity{Name: "ben", Role: "staff", Groups: []string{"support"}}
	p := &Policy{
		Permissions: []Permission{{Allow: []string{"finance-admins"}, To: []string{"close books"}, Where: "any"}},
	}
	if ok, _ := p.Decide(inGroup, "close books", nil); !ok {
		t.Error("an identity in the allowed group was denied")
	}
	if ok, _ := p.Decide(notInGroup, "close books", nil); ok {
		t.Error("an identity not in the allowed group was permitted")
	}
}
