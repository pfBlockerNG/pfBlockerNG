package update

import (
	"maps"
	"strings"
	"time"
)

// countryDataAge is how long the MaxMind data may go without a successful check before the user is told: well before the 30 days in
// which MaxMind requires an update (issue #5907).
const countryDataAge = 7 * 24 * time.Hour

// CountryDataOld is the failure of country data that was not updated for countryDataAge, and whether there is one. open are the
// failures Updates left, checked is the last successful check (0: there is no data), and off whether scheduled work is disabled, which
// alone stops the daily check. Country lists that no conversion makes are as old as the first one that failed; a failed
// download is named before it.
func CountryDataOld(open []Failure, checked int64, off bool, now time.Time) (Failure, bool) {
	var params map[string]any
	why := ""
	for _, f := range open {
		if strings.HasPrefix(f.Resource, "extra/geoip/") {
			if f.Resource == conversionWork {
				checked = min(checked, f.Since)
				if params != nil {
					continue
				}
			}
			params = map[string]any{"reason": f.Code}
			maps.Copy(params, f.Params)
		}
	}
	if off {
		params, why = map[string]any{"reason": "updates_off"}, ": scheduled work is disabled (scheduledWorkDisabled), so nothing checks for new data"
	}
	if checked == 0 || now.Sub(time.Unix(checked, 0)) < countryDataAge {
		return Failure{}, false
	}
	return Failure{Resource: "extra/geoip", Stage: "download", Code: "country_data_old", Params: params, Since: checked,
		Message: "the MaxMind country data was not updated since " + time.Unix(checked, 0).UTC().Format(time.DateOnly) + why}, true
}
