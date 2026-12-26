package update

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// dnsAppliedName is the file in Core's state folder that holds the DNS settings of the last Update that applied them (issue #6100).
const dnsAppliedName = "dns.applied.json"

// dnsWaits are the settings that decide what pfB-DNS blocks, allows or answers differently, or whom pfB-ZTA protects, and that no
// snapshot file holds: a saved one waits for an Update as the others do. Every other setting of these projections that pfB-DNS reads
// itself says how the service runs, and takes effect once Core has read it.
var dnsWaits = map[string][]string{
	"dns":          {"noAaaa", "noAaaaList", "groupPolicy", "groupPolicyBypassList"},
	"policy/dnsbl": {"enabled"},
	"pfbdns":       {"ztaMode", "ztaInterfaces", "ztaExempt"},
}

// DNSApplied is each setting of dnsWaits as the last Update that applied them had it, by projection and field; none while no Update has
// (a first start, an upgrade) or the file cannot be read: the settings Core holds then count, so a first start serves without an Update.
func DNSApplied(dir string) map[string]map[string]any {
	var applied map[string]map[string]any
	if b, err := os.ReadFile(filepath.Join(dir, dnsAppliedName)); err != nil || json.Unmarshal(b, &applied) != nil {
		return nil
	}
	return applied
}

// recordDNS writes what DNSApplied reads, from the settings of this Update's start. The apply that follows, and pfB-DNS at its end, read it.
func (u *updater) recordDNS() error {
	applied := map[string]map[string]any{}
	for id, fields := range dnsWaits {
		values, err := u.settings.GetClear(id)
		if err != nil {
			return err
		}
		applied[id] = map[string]any{}
		for _, name := range fields {
			applied[id][name] = values[name]
		}
	}
	out, err := json.Marshal(applied)
	if err != nil {
		return err
	}
	return writeList(filepath.Join(u.stateDir, dnsAppliedName), string(out))
}
