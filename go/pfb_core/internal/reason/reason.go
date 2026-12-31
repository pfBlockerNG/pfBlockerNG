// Package reason says why Core refuses a setting or a request, or leaves a setting out, for a person (Message) and for a program that shows its own text
// (Code and Params, issue #5120). docs/misc/core-api-protocol.md "Codes of the settings checks" lists every code.
package reason

import "fmt"

// Kind is one sentence: its code, its English as a format, and the name of each value the format takes, in order.
type Kind struct {
	code, format string
	params       []string
}

// New is the kind of one sentence. A test reads the calls in the source, so each argument is a literal.
func New(code, format string, params ...string) Kind { return Kind{code, format, params} }

// Reason is a Kind with its values. A param shows no more than the message does: never a secret.
type Reason struct {
	Code    string         `json:"code"`
	Params  map[string]any `json:"params,omitempty"`
	Message string         `json:"-"`
}

// With is k with its values: one string, number or list of strings for each of its params.
func (k Kind) With(values ...any) *Reason {
	r := &Reason{Code: k.code, Message: fmt.Sprintf(k.format, values...)}
	if len(values) > 0 {
		r.Params = make(map[string]any, len(values))
	}
	for i, v := range values {
		r.Params[k.params[i]] = v
	}
	return r
}

// Why is a Reason as an answer carries it beside its own `reason` or `message` (issue #6462).
type Why struct {
	ReasonCode   string         `json:"reasonCode,omitempty"`
	ReasonParams map[string]any `json:"reasonParams,omitempty"`
}

// Why is r beside its English.
func (r *Reason) Why() Why { return Why{r.Code, r.Params} }
