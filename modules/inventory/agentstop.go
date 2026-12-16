package inventory

// Agent choices of a removal (DELETE /inventory/devices/{id}?agent=). Removing a device deletes it and everything known about it and
// nothing keeps it out (INV-59): seen again it is a new device under To review. Keeping a device known but not watched is Ignore (INV-38).
const (
	AgentKeep = "keep" // the agent is left alone: it adds the device back on its next report
	AgentStop = "stop" // the agent's record goes (and its token, when made for this device alone)
)

// agentsOn reports whether the Agents module is on (no gate: on). With it off nothing reports for a device's agent, so a removal
// offers no agent choice.
func (s *Service) agentsOn() bool { return s.modules == nil || s.modules.Enabled("agent-intake") }
