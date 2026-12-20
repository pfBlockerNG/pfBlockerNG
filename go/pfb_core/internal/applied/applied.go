// Package applied is a resource cursor as the Core API carries it (docs/misc/core-api-protocol.md "Resources"): a generation
// as a decimal string and a digest, and their field errors. (The name is from the applied report pfB-DNS made until Core hosted
// it, #4303.)
package applied

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
)

// FieldError is one field a report or a cursor gets wrong.
type FieldError struct {
	Field   string `json:"field"`
	Message string `json:"message"`
	// Code and Params are those of a setting at fault (package settings); a cursor's errors have none.
	Code   string         `json:"code,omitempty"`
	Params map[string]any `json:"params,omitempty"`
}

// Cursor is a cursor as the API carries it: a generation as a decimal string and a digest; a null field is absent.
type Cursor struct {
	Generation *string `json:"generation"`
	Digest     *string `json:"digest"`
}

// ParseCursor is id's cursor (nil: none) or the field errors of the id or the cursor. A field name carries the id as
// given, which passed resources.ValidID or was reported as "a key is not a resource id" alone.
func ParseCursor(id string, c *Cursor) (*resources.Cursor, []FieldError) {
	field := "resources." + id + "."
	switch {
	case !resources.ValidID(id): // never quoted: a key may be as long as the body
		return nil, []FieldError{{Field: "resources", Message: "a key is not a resource id"}}
	case c == nil:
		return nil, []FieldError{{Field: "resources", Message: fmt.Sprintf("the cursor of %q must be a JSON object", id)}}
	case c.Generation == nil && c.Digest == nil:
		return nil, nil
	case c.Generation == nil:
		return nil, []FieldError{{Field: field + "generation", Message: "required with digest"}}
	case c.Digest == nil:
		return nil, []FieldError{{Field: field + "digest", Message: "required with generation"}}
	}
	var bad []FieldError
	g, err := strconv.ParseUint(*c.Generation, 10, 64)
	if err != nil {
		bad = append(bad, FieldError{Field: field + "generation", Message: "must be a string of decimal digits that fits 64 bits"})
	}
	if d := *c.Digest; len(d) != 32 || strings.Trim(d, "0123456789abcdef") != "" {
		bad = append(bad, FieldError{Field: field + "digest", Message: "must be 32 lower-case hexadecimal characters"})
	}
	if bad != nil {
		return nil, bad
	}
	return &resources.Cursor{Generation: g, Digest: *c.Digest}, nil
}
