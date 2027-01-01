package dnslisten

import (
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

// ODoHRelay validates the configured relay endpoint before any HTTPS request.
func ODoHRelay(raw string) (*url.URL, error) {
	relay, err := url.Parse(raw)
	if err != nil || relay.Scheme != "https" || relay.Hostname() == "" || relay.User != nil ||
		relay.Fragment != "" || relay.RawQuery != "" || relay.ForceQuery {
		return nil, errors.New("ODoH relay needs an HTTPS URL without user information, a query, or a fragment")
	}
	if port := relay.Port(); port != "" {
		if _, ok := ListenerPort(port); !ok {
			return nil, errors.New("ODoH relay port must be from 1 to 65535")
		}
	}
	if relay.Path == "" {
		relay.Path = "/"
	}
	return relay, nil
}

// ODoHServer is a named DNS server and the HTTPS relay that fronts it. An optional address pins the key fetch's connection.
func ODoHServer(address, host, relay string) (Server, bool) {
	server, ok := UpstreamServer("odoh", address, host)
	if !ok || !odohHostname(server.Host) {
		return Server{}, false
	}
	u, err := ODoHRelay(relay)
	if err != nil {
		return Server{}, false
	}
	server.RelayURL = u.String()
	return server, true
}

func odohHostname(name string) bool {
	if _, err := netip.ParseAddr(name); err == nil || name == "" || len(name) > 253 {
		return false
	}
	for label := range strings.SplitSeq(name, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}
