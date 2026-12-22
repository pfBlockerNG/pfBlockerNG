package settings

import "strings"

// hooksProjection is settings/hooks (issue #4031): the Update hook rows, in list order, as the Outpost's Hooks page stores
// them. It is read-only: the Outpost owns the rows. A script is a file name of the hook directory named for its row's fire
// point; whether the file exists is checked where the hook runs. tests/core/fixtures/settings_hooks_parity.json is the parity
// fixture. A Starlark hook's credentialSets are the ids of the credential sets it gets (issue #5490).
func hooksProjection() Projection {
	return Projection{ID: "hooks", ReadOnly: true, Fields: []Field{
		{Name: "rows", Type: TypeList, Default: []any{}, Key: "id", Check: checkHook, Items: []Field{
			{Name: "id", Type: TypeString, Default: "", Pattern: `^(?:0|[1-9][0-9]*)$`}, // the row's index in the stored list
			{Name: "when", Type: TypeEnum, Default: "pre", Enum: []string{"pre", "post"}},
			{Name: "script", Type: TypeString, Default: "", Pattern: `^hook_(?:pre|post)_[^/\p{C}]*\.(?:sh|py|star)$`},
			{Name: "description", Type: TypeString, Default: "", Pattern: `^[^\p{C}]*$`},
			{Name: "timeout", Type: TypeInt, Default: int64(60), Min: new(int64(1))}, // seconds
			{Name: "enabled", Type: TypeBool, Default: false},
			{Name: "credentialSets", Type: TypeList, Default: []any{}, Key: "id", Items: []Field{
				{Name: "id", Type: TypeString, Default: "", Pattern: `^[A-Za-z0-9_-]{1,64}$`},
			}},
		}},
	}}
}

// checkHook holds a row's script to its fire point: hook_pre_* runs at pre, hook_post_* at post. Only a .star one has credential sets.
func checkHook(item map[string]any) []FieldError {
	script := item["script"].(string)
	switch {
	case !strings.HasPrefix(script, "hook_"+item["when"].(string)+"_"):
		return []FieldError{at("script", hookScriptName.With())}
	case len(item["credentialSets"].([]any)) > 0 && !strings.HasSuffix(script, ".star"):
		return []FieldError{at("credentialSets", hookCredentialSets.With())}
	}
	return nil
}
