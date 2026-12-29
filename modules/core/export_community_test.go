package core

// ExportRelayDial is relayDial for the external tests.
func ExportRelayDial(network, address string) error { return relayDial(network, address, nil) }

// ExportSetBuiltInRelay stands for a release whose DefaultRelayURL is u.
func (m *Community) ExportSetBuiltInRelay(u string) { m.builtIn = u }
func (m *Community) ExportSetNamesKey(k string)     { m.namesKey = k }
