package main

import (
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"
)

// WHEN SaveListScript carries create THEN it only makes a new script: a name the admin already has is a conflict that leaves
// the script and no temporary file, while a save without create still replaces it (#4454).
func TestSaveListScriptWithCreateNeverReplacesAScript(t *testing.T) {
	r := newScriptRig(t)
	r.write(t, filepath.Join(r.builtin, "ip_pre_pfB_AWS_EU.star"), "builtin\n")
	for name, mode := range map[string]os.FileMode{"ip_pre_mine.sh": 0o755, "ip_pre_mine.star": 0o644} {
		if _, err := r.call(t, "SaveListScript", `{"requestId":"c1-`+name+`","name":"`+name+`","content":"first","create":true}`); err != nil {
			t.Fatalf("create of the new script %s: %v", name, err)
		}
		if info, err := os.Stat(filepath.Join(r.admin, name)); err != nil || info.Mode().Perm() != mode {
			t.Errorf("created %s: %v, %v; want mode %v", name, info, err, mode)
		}
		if _, err := r.call(t, "SaveListScript", `{"requestId":"c2-`+name+`","name":"`+name+`","content":"second","create":true}`); apiCode(err) != codeConflict {
			t.Errorf("create of the existing script %s: %v, want conflict", name, err)
		}
		if content, _, err := r.read(t, name); err != nil || content != "first" {
			t.Errorf("after the refused create %s = %q, %v; want the first body", name, content, err)
		}
	}
	if _, err := r.call(t, "SaveListScript", `{"requestId":"b","name":"ip_pre_pfB_AWS_EU.star","content":"x","create":true}`); apiCode(err) != codeInvalidArgument {
		t.Errorf("create of a built-in's name: %v, want invalid_argument", err)
	}
	if entries, err := os.ReadDir(r.admin); err != nil || len(entries) != 2 {
		t.Errorf("the admin folder holds %v, %v; want the two scripts and no temporary file", entries, err)
	}
	if _, err := r.call(t, "SaveListScript", `{"requestId":"s","name":"ip_pre_mine.sh","content":"third"}`); err != nil {
		t.Fatalf("save without create: %v", err)
	}
	if content, _, _ := r.read(t, "ip_pre_mine.sh"); content != "third" {
		t.Errorf("after a save without create the script = %q, want the new body", content)
	}
}

// WHEN several creates of one name run at once THEN exactly one makes the script, and it holds that one's body.
func TestConcurrentCreatesOfOneListScriptHaveOneWinner(t *testing.T) {
	r := newScriptRig(t)
	const n = 16
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			_, errs[i] = r.call(t, "SaveListScript", fmt.Sprintf(`{"requestId":"c%d","name":"ip_pre_race.sh","content":"body %d","create":true}`, i, i))
		})
	}
	wg.Wait()
	winner := -1
	for i, err := range errs {
		switch {
		case err == nil && winner < 0:
			winner = i
		case err == nil:
			t.Errorf("creates %d and %d both made the script", winner, i)
		case apiCode(err) != codeConflict:
			t.Errorf("create %d: %v, want conflict", i, err)
		}
	}
	if winner < 0 {
		t.Fatal("no create made the script")
	}
	if content, _, err := r.read(t, "ip_pre_race.sh"); err != nil || content != fmt.Sprintf("body %d", winner) {
		t.Errorf("the script = %q, %v; want the body of create %d", content, err, winner)
	}
}
