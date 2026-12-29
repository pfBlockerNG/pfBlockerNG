package decider

import (
	"fmt"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/dnsbl"
)

// Layer is what one Group Policy decides (issue #1621), as WriteSnapshot builds it: like Baseline, from a DNSBL set and the dns and
// policy/dnsbl settings, here with the policy's own values in them.
type Layer struct {
	ID          string
	Bypass      bool // it permits everything: nothing below is read
	Set         dnsbl.Set
	DNS, Policy map[string]any
	Off         Features // what it switches off in every layer after it
}

// Features are the switches that a Group Policy can leave alone, turn on, or turn off for every layer after it (issue #1617). The
// snapshot file holds them: a bit keeps its meaning.
type Features uint16

const (
	FeatureNoAAAA Features = 1 << iota
	FeatureSafeSearch
	FeatureYouTube
	FeatureDoH
	FeatureTLDAllow
	FeatureIDN
	FeatureCNAME
	FeatureTop1m
)

// Policies are the Group Policies of one Update: what each that is on decides, and who all of them apply to and when, in their order
// (clientpolicy.Config as JSON), which the decider holds for Core as it is (DNSBLStatus.Clients). One file has both, so both change
// together.
type Policies struct {
	Clients []byte
	Layers  []Layer
}

// fileLayer is a layer in the file, in the order their tables follow; one that bypasses all has none.
type fileLayer struct {
	ID     string
	Bypass bool
	Off    Features
}

func (l Layer) fault(err error) error {
	if l.ID == "" {
		return err
	}
	return fmt.Errorf("the Group Policy %s: %w", l.ID, err)
}
