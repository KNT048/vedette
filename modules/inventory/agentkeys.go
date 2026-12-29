package inventory

// AgentKeys are the keys a box matches an agent's program by (its product's exploited-list names), for a reader outside a box: the
// feed run, which asks whether the box's own names already reach a program of a public package index.
func AgentKeys(it SoftwareItem) []string {
	id, _ := identify(it, agentSources[0])
	return matchKeys(id.productKey, false)
}
