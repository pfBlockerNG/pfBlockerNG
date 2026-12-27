package main

import (
	"crypto/sha256"
	"fmt"
	"strings"
)

// feed1ID is the id of the feed Feed1, and feed1 what the schedule and an Update call it.
const (
	feed1ID = "feed0001-0000-4000-8000-000000000001"
	feed1   = "ipv4:" + feed1ID
)

// feedID is an id for the feed name, the same each time.
func feedID(name string) string {
	h := fmt.Sprintf("%x", sha256.Sum256([]byte(name)))
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// feedJSON is the feed name with the members given, and entryJSON the entry of a group that refers to it.
func feedJSON(name string, members ...string) string {
	return "{" + strings.Join(append([]string{fmt.Sprintf(`"id":%q,"name":%q`, feedID(name), name)}, members...), ",") + "}"
}

func entryJSON(name string, members ...string) string {
	return "{" + strings.Join(append([]string{fmt.Sprintf(`"ref":%q`, feedID(name))}, members...), ",") + "}"
}
