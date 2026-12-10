package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update"
)

// feedDataNames are the lists an Update writes in Core's database folder, and the files of 3.x's that may still sit beside them.
var feedDataNames = []string{"original", "dnsbl", "dnsblorig", "deny", "permit", "match", "native", "ET", "snapshot", "masterfile",
	"mastercat"}

// dataMethods is ClearFeedData (issue #4450): the wizard reset has Core empty its lists, since root writes nothing in Core's
// database folder db. The lists are an Update's: while one runs, nothing is removed and the answer is conflict (gate nil: no
// Updates). A link is removed as a link. Root only: the wizard runs as root.
func dataMethods(db string, gate *update.Gate) map[string]method {
	return map[string]method{
		"ClearFeedData": {mutating: true, call: func(_ context.Context, params []byte) (any, error) {
			var p struct {
				RequestID string `json:"requestId"`
			}
			if err := decodeParams(params, &p); err != nil {
				return nil, err
			}
			remove := func() error {
				var errs []error
				for _, name := range feedDataNames {
					errs = append(errs, os.RemoveAll(filepath.Join(db, name)))
				}
				return errors.Join(errs...)
			}
			var err error
			if gate == nil {
				err = remove()
			} else {
				err = gate.Hold(remove)
			}
			switch {
			case errors.Is(err, update.ErrRunning):
				return nil, newError(codeConflict, "an Update is running and writes the lists; ask again after it")
			case err != nil:
				return nil, newError(codeUnavailable, "the lists were not all removed: "+err.Error())
			}
			return struct{}{}, nil
		}},
	}
}
