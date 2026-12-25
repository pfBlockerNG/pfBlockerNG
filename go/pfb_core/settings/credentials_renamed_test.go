package settings

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedbundle"
)

type credentialsBackend struct{ sets string }

func (b credentialsBackend) Read(context.Context) (Stored, error) {
	return Stored{Initialized: true, Revision: 1, Projections: map[string]map[string]json.RawMessage{"credentials": {"sets": json.RawMessage(b.sets)}}}, nil
}

func (credentialsBackend) Write(context.Context, uint64, map[string]map[string]any, Renamed) (uint64, error) {
	return 0, errPlatformOwns
}

// WHEN the feeds catalog renamed a field of a credential set THEN Core's own reads find its value by each of its names, and what the store
// holds, which a save sends back to the platform, stays as stored (#5692).
func TestARenamedCredentialFieldIsReadByEachName(t *testing.T) {
	st, err := Load(credentialsBackend{`[{"id":"acme","values":[{"name":"key","value":"k"},{"name":"other","value":"o"}]},
		{"id":"new","values":[{"name":"token","value":""},{"name":"key","value":"old"}]},{"id":"plain","values":[{"name":"key","value":"p"}]}]`}, Production())
	if err != nil {
		t.Fatal(err)
	}
	fields := map[string][]string{"token": {"api_key", "key"}, "absent": {"gone"}}
	st.UseCatalog(feedbundle.Catalog{Renamed: map[string]map[string][]string{"acme": fields, "new": fields}})
	got, err := st.GetClear("credentials")
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, set := range got["sets"].([]any) {
		set := set.(map[string]any)
		for _, v := range set["values"].([]any) {
			v := v.(map[string]any)
			found[fmt.Sprint(set["id"], ".", v["name"])] = v["value"].(string)
		}
	}
	want := map[string]string{"acme.key": "k", "acme.other": "o", "acme.token": "k", "acme.api_key": "k",
		"new.token": "", "new.key": "old", "new.api_key": "", "plain.key": "p"} // a value under the new name, even none, is the one in force
	if fmt.Sprint(found) != fmt.Sprint(want) {
		t.Errorf("credentials = %v, want %v", found, want)
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	if n := len(st.values["credentials"]["sets"].([]any)[0].(map[string]any)["values"].([]any)); n != 2 {
		t.Errorf("the store now holds %d values of acme, want the 2 stored", n)
	}
}
