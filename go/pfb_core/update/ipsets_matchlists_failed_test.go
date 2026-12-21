package update

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

// What an Update that fails among the Match lists leaves for the next one (issue #5158).

// Scenario: a Match list that cannot be removed goes with the next Update
// GIVEN the excluded countries' list an Update wrote, and a folder in its way that cannot be removed
// WHEN its action is no longer Match, so an Update fails to remove it, and the next one finds the list again
// THEN that one removes it.
func TestAMatchListThatCannotBeRemovedGoesWithTheNextUpdate(t *testing.T) {
	t.Parallel()
	s, in := matchFixture(t, map[string]any{"dMax": true, "countryWhitelistAction": "match"})
	build(t, s, in)
	in.Settings["policy/ip"]["countryWhitelistAction"] = "ignore"
	blocked(t, filepath.Join(generatedDir(s), exemptList), func() { wantFailedBuild(t, s, in) })
	build(t, s, in)
	wantGenerated(t, s, "after the next Update", map[string]string{})
}

// Scenario: an Update that cannot save its state leaves no Match list the next one does not know
// GIVEN lists built with no action set to Match, and a folder in the way of the state
// WHEN an action is set to Match, so an Update fails to save its state, and the setting is taken back before the next one
// THEN no Match list is there.
func TestAnUpdateThatCannotSaveItsStateLeavesNoMatchList(t *testing.T) {
	t.Parallel()
	s, in := matchFixture(t, map[string]any{"dMax": true, "countryWhitelistAction": "ignore"})
	build(t, s, in)
	in.Settings["policy/ip"]["countryWhitelistAction"] = "match"
	blocked(t, filepath.Join(s.StateDir, ipStateName), func() { wantFailedBuild(t, s, in) })
	in.Settings["policy/ip"]["countryWhitelistAction"] = "ignore"
	build(t, s, in)
	wantGenerated(t, s, "after the next Update", map[string]string{})
}

// blocked runs do with a folder that holds something in place of the file path, which no user can replace or remove, and then
// puts the file back.
func blocked(t *testing.T, path string, do func()) {
	t.Helper()
	aside := filepath.Join(t.TempDir(), "aside")
	if err := os.Rename(path, aside); err != nil {
		t.Fatal(err)
	}
	mkdirs(t, filepath.Join(path, "in the way"))
	do()
	if err := os.RemoveAll(path); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(aside, path); err != nil {
		t.Fatal(err)
	}
}

func wantFailedBuild(t *testing.T, s IPSets, in IPInput) {
	t.Helper()
	if _, err := s.Build(context.Background(), in); err == nil {
		t.Fatal("the Update did not fail")
	}
}
