//go:build !freebsd && !linux

package neighbours

import "errors"

// table is for the platforms Core and the Outposts run on.
var table = func() ([]neighbour, error) { return nil, errors.New("not on this platform") }
