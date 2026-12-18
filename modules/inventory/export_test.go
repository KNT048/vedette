package inventory

// WaitRecogPasses waits for the service's background passes of Recog (recogPassAll) to end: a test reads their result, and its
// database outlives them.
func (s *Service) WaitRecogPasses() { s.recogBg.wg.Wait() }
