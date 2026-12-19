package main

import "runtime/debug"

// packageVersion is the version of the package this Core ships in, set by the linker (scripts/build-pfb-dns.py
// --package-version, #4978); empty in a build without one.
var packageVersion string

// coreVersion is the version Core answers and logs.
func coreVersion() string {
	info, ok := debug.ReadBuildInfo()
	return versionOf(packageVersion, info, ok)
}

// versionOf is the package's version as pfSense's metrics export writes it ("v" before it), else what the Go build recorded:
// its module's version, else the start of its commit's, with "+dirty" for a modified checkout; else pfSense's word for none.
func versionOf(pkg string, info *debug.BuildInfo, ok bool) string {
	if pkg != "" {
		return "v" + pkg
	}
	if !ok {
		return "v??"
	}
	if v := info.Main.Version; v != "" && v != "(devel)" {
		return v
	}
	var commit, dirty string
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision" && len(s.Value) >= 12:
			commit = s.Value[:12]
		case s.Key == "vcs.modified" && s.Value == "true":
			dirty = "+dirty"
		}
	}
	if commit == "" {
		return "v??"
	}
	return commit + dirty
}
