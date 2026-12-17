package crowdsec

type familyBans struct {
	Total   int            `json:"total"`
	Origins map[string]int `json:"origins"`
}

type spoaStatus struct {
	Enabled       bool   `json:"enabled"`
	AppSecEnabled bool   `json:"appsec_enabled"`
	Lookups       uint64 `json:"lookups"`
	Blocked       uint64 `json:"blocked"`
	AppSecLookups uint64 `json:"appsec_lookups"`
	AppSecBlocked uint64 `json:"appsec_blocked"`
	AppSecErrors  uint64 `json:"appsec_errors"`
	CaptchaServed uint64 `json:"captcha_served"`
	CaptchaSolved uint64 `json:"captcha_solved"`
	EntriesV4     int    `json:"entries_v4"`
	EntriesV6     int    `json:"entries_v6"`
}

// Status is what the Status page and the metrics export read (Core's CrowdSecStatus). Times are Unix seconds, 0 for never;
// maps are keyed "ipv4" and "ipv6". It never holds the key.
type Status struct {
	Version                string                  `json:"version"`
	StartTime              int64                   `json:"start_time"`
	UpdateFrequencySeconds int64                   `json:"update_frequency_seconds"`
	UpdatedAt              int64                   `json:"updated_at"`
	LastPull               int64                   `json:"last_pull"`
	LastErrorTime          int64                   `json:"last_error_time"`
	LastError              string                  `json:"last_error"`
	LAPIRequests           uint64                  `json:"lapi_requests"`
	LAPIErrors             uint64                  `json:"lapi_errors"`
	Banned                 map[string]familyBans   `json:"banned"`
	Dropped                map[string]RuleCounters `json:"dropped"`
	SPOA                   *spoaStatus             `json:"spoa,omitempty"`
}
