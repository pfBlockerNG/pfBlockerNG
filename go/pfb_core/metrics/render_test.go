package metrics

import (
	"encoding/json"
	"os"
	"slices"
	"strings"
	"testing"
)

type fixtureCase struct {
	Name  string
	Given Data
	Want  []string
}

func fixture(t *testing.T) []fixtureCase {
	t.Helper()
	b, err := os.ReadFile("../../../tests/core/fixtures/metrics_render.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct{ Cases []fixtureCase }
	if err := json.Unmarshal(b, &f); err != nil || len(f.Cases) == 0 {
		t.Fatalf("the fixture has no cases: %v", err)
	}
	for _, c := range f.Cases {
		for i := range c.Given.Groups {
			c.Given.Groups[i].Group = rawBytes(c.Given.Groups[i].Group)
		}
		for i := range c.Given.Totals {
			c.Given.Totals[i].Group = rawBytes(c.Given.Totals[i].Group)
		}
		for i := range c.Given.Blocked {
			c.Given.Blocked[i].Group = rawBytes(c.Given.Blocked[i].Group)
		}
	}
	return f.Cases
}

// rawBytes is s with each character from U+E080 to U+E0FF as the byte it stands for in the fixture.
func rawBytes(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 0xE080 && r <= 0xE0FF {
			b.WriteByte(byte(r))
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Scenario (#4974): the same data makes the same text here and in pfb_metrics_render(), which runs the same fixture
// (MetricsRenderTest), and the same text on every render, whatever order Go walks a map in.
func TestRenderMakesTheTextOfTheSharedFixture(t *testing.T) {
	t.Parallel()
	for _, c := range fixture(t) {
		t.Run(c.Name, func(t *testing.T) {
			want := strings.Join(c.Want, "\n") + "\n"
			for range 5 {
				if got := Render(c.Given); got != want {
					t.Fatalf("the text differs\n--- got\n%s\n--- want\n%s", got, want)
				}
			}
		})
	}
}

// Scenario (#4974): the fixture leaves no source and no family of the renderer out.
func TestTheSharedFixtureNamesEveryFamilyAndSource(t *testing.T) {
	t.Parallel()
	all := ""
	for _, c := range fixture(t) {
		all += strings.Join(c.Want, "\n")
	}
	src, err := os.ReadFile("render.go")
	if err != nil {
		t.Fatal(err)
	}
	families := 0
	for _, part := range strings.Split(string(src), `family("`)[1:] {
		name, _, _ := strings.Cut(part, `"`)
		families++
		if !strings.Contains(all, "# TYPE "+name+" ") {
			t.Errorf("no case of the fixture has the family %s", name)
		}
	}
	if families < 20 {
		t.Errorf("only %d families were found in render.go", families)
	}
	for _, source := range sources {
		for _, up := range []string{"0", "1"} {
			if !strings.Contains(all, `pfblockerng_metrics_source_up{source="`+source+`"} `+up) {
				t.Errorf("no case of the fixture has the source %s at %s", source, up)
			}
		}
	}
}

// Scenario (#4974): a counter above the signed 64-bit range is written as it is, not as a float or a negative number.
func TestACounterKeepsAllOf64Bits(t *testing.T) {
	t.Parallel()
	got := Render(Data{RulePackets: map[string]uint64{"pfB_A_v4": 1<<64 - 1}})
	if !slices.Contains(strings.Split(got, "\n"), `pfblockerng_ip_rule_packets_total{table="pfB_A_v4"} 18446744073709551615`) {
		t.Errorf("the counter was changed:\n%s", got)
	}
}
