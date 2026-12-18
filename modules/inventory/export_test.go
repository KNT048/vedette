package inventory

// WaitRecogPasses waits for Recog's background passes (recogReapply) to end: a test reads their result, and its database outlives them.
func WaitRecogPasses() { recogPasses.Wait() }
