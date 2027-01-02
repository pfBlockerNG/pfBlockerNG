package update

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dns/decider"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/resources"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/settings"
)

const preparedDNSBLSuffix = ".prepared"
const preparedDNSBLInputs = ".inputs"

// RebuildDNSBLSnapshot rebuilds a snapshot of an older version before Core starts DNS. It takes only the
// locally published lists and settings. If an Update survived Core, that worker owns the snapshot.
func RebuildDNSBLSnapshot(ctx context.Context, stateDir, dbDir, share, path string, store *resources.Store, saved settings.Snapshot) error {
	return upgradeDNSBLSnapshot(ctx, stateDir, dbDir, share, path, store, saved, false)
}

// PrepareDNSBLSnapshot builds beside the old file while the old Core can still serve it.
func PrepareDNSBLSnapshot(ctx context.Context, stateDir, dbDir, share, path string, store *resources.Store, saved settings.Snapshot) error {
	return upgradeDNSBLSnapshot(ctx, stateDir, dbDir, share, path, store, saved, true)
}

func upgradeDNSBLSnapshot(ctx context.Context, stateDir, dbDir, share, path string, store *resources.Store, saved settings.Snapshot, prepare bool) error {
	snap := dnsblUpgradeSettings(saved)
	// pfB-DNS reads the snapshot until an Update applies that DNSBL is off (#6100), so a saved "off" alone does not make it unneeded.
	on := settingBool(snap["policy/dnsbl"], "enabled") || settingBool(DNSApplied(stateDir)["policy/dnsbl"], "enabled")
	if store == nil || !on || !settingBool(snap["dns"], "pfbDnsEnabled") || settingBool(snap["ingest"], "packageDisabled") {
		return nil
	}
	staged := path + preparedDNSBLSuffix
	inputs := staged + preparedDNSBLInputs
	legacy := decider.LegacySnapshot(path)
	_, stagedErr := os.Stat(staged)
	_, tempErr := os.Stat(staged + ".tmp")
	if legacy == "" && (prepare || stagedErr != nil && tempErr != nil) {
		return nil
	}
	lock, err := operationLock(filepath.Join(stateDir, "update.log"))
	if err != nil {
		return err
	}
	defer lock.Close()
	legacy = decider.LegacySnapshot(path)
	if !prepare {
		if recorded, err := os.ReadFile(inputs); legacy != "" && err == nil {
			key, err := dnsblPreparationKey(legacy, dbDir, share, store, snap)
			if err == nil && string(recorded) == key && decider.CheckSnapshot(staged) == nil {
				if err := os.Rename(staged, path); err != nil {
					return err
				}
				if dir, err := os.Open(stateDir); err == nil {
					_ = dir.Sync()
					_ = dir.Close()
				}
				discardDNSBLPreparation(staged, inputs)
				return nil
			}
		}
		discardDNSBLPreparation(staged, inputs)
		if legacy == "" {
			return nil // the last Update replaced it before we took the lock
		}
		return buildDNSBLUpgrade(ctx, dbDir, share, path, store, snap)
	}
	if legacy == "" {
		return nil
	}

	// Clearing the receipt first means a failed retry or interrupted build cannot authorize an older preparation.
	for _, file := range []string{inputs, staged, staged + ".tmp"} {
		if err := os.Remove(file); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	}
	key, err := dnsblPreparationKey(legacy, dbDir, share, store, snap)
	if err != nil {
		return err
	}
	if err := buildDNSBLUpgrade(ctx, dbDir, share, staged, store, snap); err != nil {
		return err
	}
	if err := os.WriteFile(inputs, []byte(key), 0o600); err != nil {
		_ = os.Remove(staged)
		return err
	}
	return nil
}

func discardDNSBLPreparation(staged, inputs string) {
	_ = os.Remove(inputs)
	_ = os.Remove(staged)
	_ = os.Remove(staged + ".tmp")
}

func dnsblUpgradeSettings(saved settings.Snapshot) map[string]map[string]any {
	snap := make(map[string]map[string]any, len(saved.Projections))
	for _, p := range saved.Projections {
		snap[strings.TrimPrefix(p.ResourceID, "settings/")] = p.Value
	}
	return snap
}

// dnsblPreparationKey records the legacy file, the held manifest and inputs outside the manifest used by the rebuild.
// The operation lock protects publication; the next Core compares the key under that same lock before it activates the file.
func dnsblPreparationKey(path, dbDir, share string, store *resources.Store, snap map[string]map[string]any) (string, error) {
	old, err := os.Stat(path)
	if err != nil {
		return "", err
	}
	manifest, err := store.Get(dnsbl.ManifestID, nil)
	if err != nil {
		return "", err
	}
	key := sha256.New()
	if err := json.NewEncoder(key).Encode([]any{filepath.Base(path), old.Size(), old.ModTime(), manifest.Generation, manifest.Digest,
		snap["dns"], snap["policy/dnsbl"], snap["policy/clients"], settings.DNSBLGroups(snap["feeds/dnsbl"]),
		snap["extras"]["top1mProvider"]}); err != nil {
		return "", err
	}
	for _, name := range []string{filepath.Join(dbDir, "top-1m.csv"),
		filepath.Join(share, "pfb_dnsbl.safesearch.conf"), filepath.Join(share, "pfb_dnsbl.youtube_restrict.conf"),
		filepath.Join(share, "pfb_dnsbl.youtube_restrictmoderate.conf"), filepath.Join(share, "pfb_dnsbl.doh.conf")} {
		part, err := dnsblPreparationFile(name)
		if err != nil {
			return "", err
		}
		_, _ = io.WriteString(key, part+"\n")
	}
	return fmt.Sprintf("%x", key.Sum(nil)), nil
}

func dnsblPreparationFile(path string) (string, error) {
	f, err := os.Open(path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", sum.Sum(nil)), nil
}

func buildDNSBLUpgrade(ctx context.Context, dbDir, share, path string, store *resources.Store, snap map[string]map[string]any) error {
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
