package update

import (
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/update/apply"
)

// Issue #4599: StartUpdate takes a pkgOp without a lifecycle (its hooks see PFB_PKG_OP alone), but the apply's lifecycle
// record is an install lifecycle's: an Update asked with a pkgOp alone hands the apply a request it takes, with no lifecycle,
// so the apply never fails after the pre-hook ran.
func TestAnUpdateWithAPkgOpAloneHandsTheApplyNoLifecycle(t *testing.T) {
	t.Parallel()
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

// Issue #4599: the install lifecycle an Update carries (a resync's record, which Core read through the settings adapter) goes
// to the apply's request, so the apply drops that record once it applies; without it Core would start an apply for it at every
// quarter hour.
func TestAnUpdateWithAnInstallLifecycleHandsItToTheApply(t *testing.T) {
	t.Parallel()
	u := &updater{req: Request{Trigger: "apply", Lifecycle: "install", PkgOp: "upgrade"}, off: true}
	r, err := u.request()
	if err != nil {
		t.Fatalf("request: %v", err)
	}
	if r.Lifecycle != "install" || r.PkgOp != "upgrade" {
		t.Errorf("the apply request carries lifecycle %q and pkgOp %q, want install and upgrade", r.Lifecycle, r.PkgOp)
	}
	body, err := apply.Encode(r)
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	if !strings.Contains(string(body), `"lifecycle":{"lifecycle":"install","pkgOp":"upgrade"}`) {
		t.Errorf("the encoded request does not carry the lifecycle: %s", body)
	}
}
