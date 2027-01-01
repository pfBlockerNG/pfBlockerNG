package update

import (
	"context"
	"errors"
	"path/filepath"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

// RebuildDNSBLSnapshot rebuilds a snapshot of an older version before Core starts DNS. It takes only the
// locally published lists and settings. If an Update survived Core, that worker owns the snapshot.
func RebuildDNSBLSnapshot(ctx context.Context, stateDir, dbDir, share, path string, store *resources.Store, saved settings.Snapshot) error {
	if store == nil || !decider.OlderSnapshot(path) {
		return nil
	}
	snap := make(map[string]map[string]any, len(saved.Projections))
	for _, p := range saved.Projections {
		snap[strings.TrimPrefix(p.ResourceID, "settings/")] = p.Value
	}
	if !dnsblActive(snap) || settingBool(snap["ingest"], "packageDisabled") {
		return nil
	}
	lock, err := operationLock(filepath.Join(stateDir, "update.log"))
	if err != nil {
		return err
	}
	defer lock.Close()
	if !decider.OlderSnapshot(path) {
		return nil // the last Update replaced it before we took the lock
	}
	set, err := dnsbl.ReadPublished(store)
	if err != nil {
		return err
	}
	dns, policy := snap["dns"], snap["policy/dnsbl"]
	set.TLDWildcard = settingBool(dns, "tldWildcard")
	s := DNSBLSet{ListDir: dbDir, SafeSearchDir: share}
	set.SafeSearch, _ = s.safeSearch(settingBool(policy, "safeSearch"), settingBool(policy, "safeSearchDoh"), policy)
	base, policies, issues := s.policyLayers(snap, set)
	for _, issue := range issues {
		if issue.Code == policyTop1mMissing {
			return errors.New(issue.Message)
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	_, err = decider.WriteSnapshot(path, base, dns, policy, policies)
	return err
}
