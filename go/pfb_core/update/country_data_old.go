package update

import (
	"maps"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedfetch"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/geoip"
)

// countryDataAge is how long the country data may go without a successful check before the user is told: well before the 30 days in
// which MaxMind requires an update (issue #5907).
const countryDataAge = 7 * 24 * time.Hour

// CountryDataOld is the failure of country data that was not updated for countryDataAge, and whether there is one. open are the
// failures Updates left, checked is the last successful check (0: there is no data), provider the one of the settings, and stop what keeps
// the daily check from asking it: "updates_off" (scheduled work is disabled), "token_missing", or "" for nothing. Country lists that no conversion makes are as old as the first one that failed; a failed
// download is named before it.
func CountryDataOld(open []Failure, checked int64, provider, stop string, now time.Time) (Failure, bool) {
	download := "extra/geoip/" + feedfetch.ExtrasSettings{CountryProvider: provider}.CountryDownload() // not the former provider's
	var params map[string]any
	for _, f := range open {
		if f.Resource == download || f.Resource == conversionWork {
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
	if stop != "" {
		params = map[string]any{"reason": stop}
	}
	if checked == 0 || now.Sub(time.Unix(checked, 0)) < countryDataAge {
		return Failure{}, false
	}
	why := map[string]string{
		"updates_off":   ": scheduled work is disabled (scheduledWorkDisabled), so nothing checks for new data",
		"token_missing": ": the settings have no token (" + provider + "Token), so nothing asks for new data"}[stop]
	name := geoip.Provider(provider)
	if name != "MaxMind" {
		if params == nil {
			params = map[string]any{}
		}
		params["provider"] = provider
	}
	return Failure{Resource: "extra/geoip", Stage: "download", Code: "country_data_old", Params: params, Since: checked,
		Message: "the " + name + " country data was not updated since " + time.Unix(checked, 0).UTC().Format(time.DateOnly) + why}, true
}
