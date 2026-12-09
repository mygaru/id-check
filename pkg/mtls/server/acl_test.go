package server

import (
	"testing"
)

func TestParseACL(t *testing.T) {
	for _, in := range []string{"", "   "} {
		acl, err := parseACL(in)
		if err != nil || acl != nil {
			t.Fatalf("parseACL(%q) = %v, %v; want nil ACL", in, acl, err)
		}
		if !acl.allows("anyone") {
			t.Fatalf("nil ACL must allow everyone")
		}
	}

	if _, err := parseACL(" , ,"); err == nil {
		t.Fatal("want error for list with no IDs")
	}

	acl, err := parseACL(" p1, p2 ,,p3")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"p1", "p2", "p3"} {
		if !acl.allows(id) {
			t.Errorf("%q should be allowed", id)
		}
	}
	for _, id := range []string{"", "p4", "P1", " p1"} {
		if acl.allows(id) {
			t.Errorf("%q should be denied", id)
		}
	}
}
