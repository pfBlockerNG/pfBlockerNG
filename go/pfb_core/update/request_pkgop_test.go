package update

import (
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// Issue #4599: StartUpdate takes a pkgOp without a lifecycle (its hooks see PFB_PKG_OP alone), but the apply's lifecycle
// record is an install lifecycle's: an Update asked with a pkgOp alone hands the apply a request it takes, with no lifecycle,
// so the apply never fails after the pre-hook ran.
func TestAnUpdateWithAPkgOpAloneHandsTheApplyNoLifecycle(t *testing.T) {
	u := &updater{req: Request{Trigger: "manual", Scope: "ip", Force: "none", PkgOp: "upgrade"}, off: true}
	r, err := u.request()
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if r.Lifecycle != "" || r.PkgOp != "" {
		t.Errorf("the apply request carries lifecycle %q and pkgOp %q, want neither", r.Lifecycle, r.PkgOp)
	}
	if _, err := apply.Encode(r); err != nil {
		t.Fatalf("the apply refuses the request of an Update asked with a pkgOp alone: %v", err)
	}
}
