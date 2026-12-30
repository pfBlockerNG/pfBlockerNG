package contain

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestAPanicIsAnErrorThatSaysWhere(t *testing.T) {
	if err := Err(func() error { panic("boom") }); err == nil || !strings.Contains(err.Error(), "boom") || !strings.Contains(err.Error(), "contain_test.go") {
		t.Errorf("Err = %v, want the panic and its place", err)
	}
	plain := errors.New("plain")
	if err := Err(func() error { return plain }); err != plain {
		t.Errorf("Err = %v, want f's own error", err)
	}
	var logged string
	logf := func(format string, args ...any) { logged += fmt.Sprintf(format, args...) }
	if !Do(logf, "the part", func() {}) || logged != "" {
		t.Errorf("a step that ends well logs %q", logged)
	}
	if Do(logf, "the part", func() { panic("boom") }) || !strings.HasPrefix(logged, "the part failed") || !strings.Contains(logged, "boom") {
		t.Errorf("a panic logs %q, want the part and the panic", logged)
	}
}
