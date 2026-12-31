# shellcheck shell=sh
# scripts/fuzz.sh: the weekly exploration of the Go module's fuzz targets. A stub go records what it is asked.

Describe 'fuzz.sh'
  setup() {
    workdir=$(mktemp -d "${SHELLSPEC_TMPBASE:-/tmp}/fuzz.XXXXXX")
    mkdir -p "$workdir/bin" "$workdir/scripts" "$workdir/go/b/deep" "$workdir/go/a"
    cp "$SHELLSPEC_PROJECT_ROOT/scripts/fuzz.sh" "$workdir/scripts/"
    printf 'func TestX(t *testing.T) {}\nfunc FuzzOne(f *testing.F) {}\nfunc FuzzOneMore(f *testing.F) {}\n' > "$workdir/go/a/x_test.go"
    printf 'func FuzzTwo(f *testing.F) {}\n' > "$workdir/go/b/deep/y_test.go"
    printf 'func FuzzHelper() {}\n' > "$workdir/go/a/no_test_file.go"
    # shellcheck disable=SC2016
    printf '#!/bin/sh\necho "$*" >> "%s"\n[ "$5" != "^$FAILS\\$" ]\n' "$workdir/calls" > "$workdir/bin/go"
    chmod +x "$workdir/bin/go"
  }
  cleanup() { rm -rf "$workdir"; }
  Before 'setup'
  After 'cleanup'
  fuzz() { failing=$1; shift; FAILS=$failing PATH="$workdir/bin:$PATH" sh "$workdir/scripts/fuzz.sh" "$@"; }

  It 'runs each target of each package alone, for the time given'
    When call fuzz none 5s
    The status should be success
    The output should include 'FuzzTwo'
    The contents of file "$workdir/calls" should equal 'test -run ^$ -fuzz ^FuzzOne$ -fuzztime 5s -fuzzminimizetime 10x ./a
test -run ^$ -fuzz ^FuzzOneMore$ -fuzztime 5s -fuzzminimizetime 10x ./a
test -run ^$ -fuzz ^FuzzTwo$ -fuzztime 5s -fuzzminimizetime 10x ./b/deep'
  End

  It 'fails when one target fails, after running the others'
    When call fuzz FuzzOne 5s
    The status should equal 1
    The output should include 'FuzzTwo'
    The lines of contents of file "$workdir/calls" should equal 3
  End

  It 'selects by the name of the target alone, for 90 seconds unless told'
    When call fuzz none '' '^FuzzTwo$'
    The status should be success
    The output should equal '== ./b/deep FuzzTwo'
    The contents of file "$workdir/calls" should equal 'test -run ^$ -fuzz ^FuzzTwo$ -fuzztime 90s -fuzzminimizetime 10x ./b/deep'
  End

  It 'does not take the name of a package for one of a target'
    When call fuzz none 5s deep
    The status should be failure
    The output should include "no such fuzz target"
  End

  It 'fails when no target is found'
    When call fuzz none 5s NoSuchTarget
    The status should be failure
    The output should include "no such fuzz target"
    The path "$workdir/calls" should not be exist
  End
End
