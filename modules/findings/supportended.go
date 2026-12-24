package findings

import "context"

// SupportEndedLine is the release line of a possible CVE whose vendor no longer supports it (PossibleItem.SupportEnded).
type SupportEndedLine struct {
	Line  string // the release line as the source that dates it writes it ("6.0"); "" when the CVE record says so (CVE)
	Ended string // the day its last support ended (YYYY-MM-DD); "" when only the CVE record says it is unsupported
	CVE   string // the CVE whose record states the line unsupported; "" when the release dates say it
}

// SupportEndedJS is contract.ts SupportEnded: one program on a release line out of support, over every device that runs it.
type SupportEndedJS struct {
	Software string                 `json:"software"`
	Line     string                 `json:"line"`
	Ended    *string                `json:"ended"`
	CVE      *string                `json:"cve"`
	Count    int                    `json:"count"`
	Devices  []SupportEndedDeviceJS `json:"devices"`
	Skipped  bool                   `json:"skipped"`
}

// SupportEndedDeviceJS is one installation of a SupportEndedJS.
type SupportEndedDeviceJS struct {
	Device   deviceRefJS   `json:"device"`
	Software softwareRefJS `json:"software"`
	Count    int           `json:"count"`
	Skipped  bool          `json:"skipped"`
}

// supportEnded groups the items of programs out of support by program and release line.
func (s *Service) supportEnded(_ context.Context, _ []PossibleItem) ([]SupportEndedJS, error) {
	return []SupportEndedJS{}, nil
}
