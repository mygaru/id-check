package server

import (
	"errors"
	"strings"
)

// partnerACL is the set of partner IDs (client cert CNs) allowed to connect.
// A nil ACL allows everyone.
type partnerACL map[string]struct{}

// parseACL parses a comma separated list of partner IDs. An empty or
// whitespace-only list returns a nil ACL (no check). A non-empty list with
// no IDs in it (e.g. ",") is an error rather than a silent deny-all.
func parseACL(list string) (partnerACL, error) {
	if strings.TrimSpace(list) == "" {
		return nil, nil
	}

	acl := partnerACL{}
	for id := range strings.SplitSeq(list, ",") {
		if id = strings.TrimSpace(id); id != "" {
			acl[id] = struct{}{}
		}
	}

	if len(acl) == 0 {
		return nil, errors.New("no partner IDs in list")
	}

	return acl, nil
}

func (a partnerACL) allows(partnerID string) bool {
	if a == nil {
		return true
	}
	_, ok := a[partnerID]
	return ok
}
