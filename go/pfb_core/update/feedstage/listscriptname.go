package feedstage

// ListScriptName is whether name is the bare file name of a list script for a group of kind (ipv4, ipv6 or dnsbl) in slot (pre or
// post), as an Update asks before it looks the file up.
func ListScriptName(name, kind, slot string) bool { return listScriptName(name, kind, slot) }
