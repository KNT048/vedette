package release

// VerifyContent checks a detached minisign signature over msg (a content statement the caller builds from the files it holds)
// with the active or the backup key of t. The same keys sign index.json and release-manifest.json, so msg must start with a
// header of its own that no other signed document can begin with (mitigation.StatementHeader does). A retired key is refused, as for anything new. The message is capped at
// MaxDocBytes and the signature at MaxSigBytes, as the index and the manifest are.
//
// Key revocations live in the stored index, which only vedette-host holds today; this check does not read them (deferred).
func VerifyContent(msg, sig []byte, t Trust) error {
	if err := t.validate(); err != nil {
		return wrap(ErrNoTrustKeys, "%v", err)
	}
	if len(sig) > MaxSigBytes {
		return wrap(ErrTooLarge, "signature")
	}
	_, err := verifyMinisign(msg, sig, t)
	return err
}

// VerifyFeedContent checks a detached minisign signature over msg, a feed file's statement (the research and identity feeds, the
// OpenJDK, bulletin and advisory facts: each with a header of its own), with the release keys of t (active, backup) or one of its
// feed keys (Trust.Feed). The feed key is the one the feed repository's daily workflow signs with; the release keys signed the feed
// before it and may still. Nothing else is checked with the feed keys. The caps are VerifyContent's. A Trust with only feed keys is
// enough (the feed tool checks what it signed with the public half alone).
func VerifyFeedContent(msg, sig []byte, t Trust) error {
	if err := t.validFeed(); err != nil {
		return wrap(ErrNoTrustKeys, "%v", err)
	}
	release := len(t.Active.Key) == 32 || len(t.Backup.Key) == 32
	if release {
		if err := t.validate(); err != nil {
			return wrap(ErrNoTrustKeys, "%v", err)
		}
	}
	if !release && len(t.Feed) == 0 {
		return wrap(ErrNoTrustKeys, "no key")
	}
	if len(sig) > MaxSigBytes {
		return wrap(ErrTooLarge, "signature")
	}
	_, err := verifyMinisignKeys(msg, sig, t, false, t.Feed)
	return err
}
