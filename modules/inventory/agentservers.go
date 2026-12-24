package inventory

import (
	"context"
)

// ServerDevices is the ids and the addresses of the devices that act as servers, for agent-intake: a silent agent of a server is told
// sooner than one of a computer. Read only.
func (s *Service) ServerDevices(ctx context.Context) (map[string]bool, error) {
	devices, err := s.DevicesOfKind(ctx, []string{"server"})
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, 2*len(devices))
	for _, d := range devices {
		out[d.ID] = true
		if d.IP != "" && d.IP != noIP {
			out[d.IP] = true
		}
	}
	return out, nil
}
