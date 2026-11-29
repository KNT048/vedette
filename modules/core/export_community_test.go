package core

// ExportRelayDial is relayDial for the external tests.
func ExportRelayDial(network, address string) error { return relayDial(network, address, nil) }
