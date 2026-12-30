#!/bin/sh
# One-time developer setup: activate tracked hooks.
#
# Run once after cloning:
#   sh scripts/setup-hooks.sh
#
# git cannot auto-apply a committed core.hooksPath (by design — cloning a repo
# must not silently install executable hooks), so this single explicit opt-in is
# the closest to "automatic".

set -eu

root=$(git rev-parse --show-toplevel)
git -C "$root" config core.hooksPath .githooks
# The interface text catalogs merge by key (.gitattributes, issue #6442). A commit older than the driver has no script
# in its tree, and then Git's own line merge runs.
git -C "$root" config merge.pfb-i18n.name 'interface text catalog, merged by key'
git -C "$root" config merge.pfb-i18n.driver \
	'if [ -f scripts/merge-i18n.py ]; then python3 scripts/merge-i18n.py %O %A %B; else git merge-file -L ours -L base -L theirs %A %O %B; fi'

printf 'core.hooksPath set to: %s\n' "$(git -C "$root" config core.hooksPath)"
printf 'Active hooks:\n'
for hook in "$root"/.githooks/*; do
	[ -f "$hook" ] || continue
	printf '  %s\n' "$(basename "$hook")"
done
