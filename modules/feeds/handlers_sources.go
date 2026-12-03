package feeds

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/knt048/vedette/core/api/oas"
	"github.com/knt048/vedette/core/apierr"
	"github.com/knt048/vedette/core/audit"
	"github.com/knt048/vedette/core/store"
)

func noSuchFeed() error { return apierr.New(http.StatusNotFound, apierr.CodeNotFound, "No such feed.") }

// ---------- S-FEED-4: the list of feeds and their settings

// FeedsGetFeedsSources implements GET /feeds/sources: the built-in feeds in display order, then the custom ones.
func (h *FeedHandlers) FeedsGetFeedsSources(ctx context.Context) (*oas.FeedsGetFeedsSourcesOK, error) {
	rows, err := h.s.sources(ctx)
	if err != nil {
		return nil, err
	}
	scheds, err := h.s.schedules(ctx)
	if err != nil {
		return nil, err
	}
	items := make([]feedDTO, 0, len(rows))
	for _, r := range rows {
		d, err := h.s.feedDTO(ctx, r, scheds)
		if err != nil {
			return nil, err
		}
		items = append(items, d)
	}
	return convert[oas.FeedsGetFeedsSourcesOK](map[string]any{"items": items})
}

// FeedsPutFeedsSourcesID implements PUT /feeds/sources/{id}: on or off, the schedule, a mirror address. A
// built-in feed with an empty url goes back to its default address.
func (h *FeedHandlers) FeedsPutFeedsSourcesID(ctx context.Context, req *oas.FeedsPutFeedsSourcesIDReq, params oas.FeedsPutFeedsSourcesIDParams) (*oas.FeedsPutFeedsSourcesIDOK, error) {
	if err := h.s.ready(ctx); err != nil {
		return nil, err
	}
	p, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	var row sourceRow
	var rematch []string  // The CVEs a distribution feed turned on or off decides
	distroSwitch := false // a distribution feed was turned on or off
	err = writeDB(ctx, h.s.DB, func(tx *sql.Tx) error {
		rematch, distroSwitch = nil, false
		cur, err := sourceTx(ctx, tx, params.ID)
		if errors.Is(err, ErrNotFound) {
			return noSuchFeed()
		}
		if err != nil {
			return err
		}
		enabled, url := cur.Enabled, cur.URL
		var parts []string
		if v, ok := req.Enabled.Get(); ok {
			enabled = v
			parts = append(parts, map[bool]string{true: "enabled", false: "disabled"}[v])
		}
		if v, ok := req.URL.Get(); ok {
			v = strings.TrimSpace(v)
			if v == "" && cur.Builtin {
				v = *cur.DefaultURL
			}
			if err := CheckURL(v); err != nil {
				return apiError(err)
			}
			if err := CheckDest(v, h.s.boxAddrs()); err != nil {
				return apiError(err)
			}
			// VulnCheck has no mirror: the key must not follow a typo to another host. Microsoft's release pages have none either, and what
			// they say decides Windows verdicts
			if (isBYOK(cur.ID) || cur.ID == winRelFeedID) && v != *cur.DefaultURL {
				return apierr.New(http.StatusBadRequest, "invalid_url", "This feed has no mirror: its address cannot be changed.")
			}
			url = v
			parts = append(parts, "address changed")
		}
		if v, ok := req.APIKey.Get(); ok {
			if !isBYOK(cur.ID) {
				return apierr.New(http.StatusBadRequest, "invalid_auth", "This feed does not use an API key.")
			}
			key := strings.TrimSpace(v)
			if key == "" { // removing the key turns the feed off and deletes what it loaded
				enabled = false
				parts = append(parts, "API key removed")
			} else {
				if err := CheckSecret(key); err != nil {
					return apiError(err)
				}
				if _, set := req.Enabled.Get(); !set {
					enabled = true // saving a key turns the feed on
				}
				parts = append(parts, "API key saved")
			}
			if err := h.s.saveFeedKey(ctx, tx, cur, key); err != nil {
				return err
			}
		}
		if enabled && isBYOK(cur.ID) {
			if _, keySet := req.APIKey.Get(); !keySet && cur.SecretID == nil {
				return apierr.New(http.StatusBadRequest, "invalid_auth", "Add your VulnCheck API key to turn this feed on.")
			}
		}
		if err := updateSettings(ctx, tx, cur.ID, enabled, url, url != cur.URL); err != nil {
			return err
		}
		if cur.ID == epssAllFeedID && (url != cur.URL || enabled && !cur.Enabled) { // review r2 #4: a new start takes the next file as it is
			if _, err := tx.ExecContext(ctx, `DELETE FROM feeds_epss_baseline`); err != nil {
				return fmt.Errorf("feeds: reset epss baseline: %w", err)
			}
		}
		if !enabled && isBYOK(cur.ID) {
			if err := purgeLoaded(ctx, tx, cur.ID); err != nil { // the data of a BYOK feed is the customer's licence: off means gone
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE feeds_source SET last_fetch = NULL, last_success = NULL, records = NULL, status = 'never', error = NULL, etag = NULL, last_modified = NULL WHERE id = ?`, cur.ID); err != nil {
				return fmt.Errorf("feeds: reset BYOK feed: %w", err)
			}
		}
		if enabled != cur.Enabled && distroFeeds[cur.ID] {
			distroSwitch = true
			if rematch, err = distroCVEs(ctx, tx, cur.ID); err != nil {
				return err
			}
		}
		if err := h.s.Audit.Append(ctx, tx, audit.Entry{User: p.Email, Action: "feeds.update", Target: cur.Name, Detail: strings.Join(parts, ", ")}); err != nil {
			return err
		}
		row, err = sourceTx(ctx, tx, cur.ID)
		return err
	})
	if err != nil {
		return nil, err
	}
	if row.ID == nvdFeedID && !row.Enabled {
		h.s.dropNVDRun()
	}
	if row.ID == cveOrgFeedID && !row.Enabled { // a download of the whole list that will not go on leaves no file behind
		if err := os.RemoveAll(h.s.recordWorkDir()); err != nil {
			h.s.Log.WarnContext(ctx, "removing the CVE records work folder failed", "error", err)
		}
	}
	if distroSwitch { // findings follow the switch now: off goes back to NVD's ranges, on uses the rows again; the rows of the other CVEs
		// (the catalogue's last 12 months) decide in findings' match pass (Catalogue)
		h.s.publish(ctx, EventRangesUpdated, RangesUpdatedEvent{CVEs: rematch, Catalogue: true})
	}
	d, err := h.s.feedDTO(ctx, row, nil)
	if err != nil {
		return nil, err
	}
	return convert[oas.FeedsPutFeedsSourcesIDOK](d)
}

// isBYOK says whether a built-in feed needs the customer's own API key.
func isBYOK(id string) bool {
	b, ok := BuiltinByID(id)
	return ok && b.BYOK
}

// saveFeedKey stores (or, with an empty key, deletes) the API key of a BYOK built-in feed through core/secrets and points
// the row at it: bearer authentication, only the last four characters kept in the row.
func (s *Service) saveFeedKey(ctx context.Context, tx *sql.Tx, cur sourceRow, key string) error {
	switch {
	case key == "":
		if _, err := tx.ExecContext(ctx, `UPDATE feeds_source SET auth_type = 'none', secret_id = NULL, secret_last4 = NULL WHERE id = ?`, cur.ID); err != nil {
			return fmt.Errorf("feeds: clear key: %w", err)
		}
		if cur.SecretID != nil { // after the row stopped pointing at it
			if err := s.Secrets.Delete(ctx, tx, *cur.SecretID); err != nil {
				return fmt.Errorf("feeds: delete key: %w", err)
			}
		}
		return nil
	case cur.SecretID != nil:
		l4, err := s.Secrets.Replace(ctx, tx, *cur.SecretID, secretPurpose, []byte(key), true)
		if err != nil {
			return fmt.Errorf("feeds: replace key: %w", err)
		}
		_, err = tx.ExecContext(ctx, `UPDATE feeds_source SET auth_type = 'bearer', secret_last4 = ? WHERE id = ?`, l4, cur.ID)
		return err
	}
	id, l4, err := s.Secrets.Seal(ctx, tx, secretPurpose, []byte(key), true)
	if err != nil {
		return fmt.Errorf("feeds: seal key: %w", err)
	}
	_, err = tx.ExecContext(ctx, `UPDATE feeds_source SET auth_type = 'bearer', secret_id = ?, secret_last4 = ? WHERE id = ?`, id, l4, cur.ID)
	return err
}

// ---------- S-FEED-4/5: custom feeds

// checkCustom applies the boundary rules of INV-2, 5, 6 and 17 to a custom feed body, in the order of the GUI
// mock (name, address, format, authentication, parsing rules, then an address another feed already uses). prev is the feed being edited, nil on create; box is
// the box's own addresses (CheckDest). It trims the text fields and treats an empty secret as "not sent" (keep the
// stored one, INV-6).
func checkCustom(ctx context.Context, tx *sql.Tx, in *feedInput, prev *sourceRow, own ownAddrs) error {
	in.Name, in.URL = strings.TrimSpace(in.Name), strings.TrimSpace(in.URL)
	if in.Auth.Secret != nil && *in.Auth.Secret == "" {
		in.Auth.Secret = nil
	}
	skip := ""
	if prev != nil {
		skip = prev.ID
	}
	others, err := customNames(ctx, tx, skip)
	if err != nil {
		return err
	}
	if err := CheckName(in.Name, others); err != nil {
		return apiError(err)
	}
	if err := CheckURL(in.URL); err != nil {
		return apiError(err)
	}
	if err := CheckDest(in.URL, own); err != nil {
		return apiError(err)
	}
	if err := CheckKindFormat(in.Kind, in.Parser.Format); err != nil {
		return apiError(err)
	}
	header, user := "", ""
	if in.Auth.HeaderName != nil {
		header = *in.Auth.HeaderName
	}
	if in.Auth.Username != nil {
		user = *in.Auth.Username
	}
	hasStored := prev != nil && prev.SecretID != nil && in.Auth.Type != AuthNone
	if err := CheckAuth(in.Auth.Type, header, user, in.Auth.Secret, hasStored); err != nil {
		return apiError(err)
	}
	if err := CheckParser(in.Kind, in.Parser); err != nil {
		return apiError(err)
	}
	return checkDuplicateURL(ctx, tx, in.URL, skip) // last, like duplicate_name of a valid body: it depends on the other feeds
}

// checkDuplicateURL refuses a custom feed address that another feed, built-in or custom, already pulls:
// the second feed would fetch the same list again and list every indicator twice. The message names that feed.
func checkDuplicateURL(ctx context.Context, tx *sql.Tx, addr, skip string) error {
	rows, err := tx.QueryContext(ctx, `SELECT name, url FROM feeds_source WHERE id != ?`, skip)
	if err != nil {
		return fmt.Errorf("feeds: read addresses: %w", err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var name, u string
		if err := rows.Scan(&name, &u); err != nil {
			return fmt.Errorf("feeds: read addresses: %w", err)
		}
		if sameAddress(addr, u) {
			return apiError(fail(ErrDuplicateURL, "The feed %q already uses this address.", name))
		}
	}
	return rows.Err()
}

// boxAddrs is Vedette itself as the pull sees it now (INV-17): unknown host addresses leave the container's own
// interfaces and gateway, which are always checked.
func (s *Service) boxAddrs() ownAddrs {
	own, _ := (&destGuard{box: s.Fetcher.BoxAddrs, gateway: s.Fetcher.Gateway, self: s.Fetcher.Self}).ownAddrs()
	return own
}

// customRow builds the stored row of a custom feed body (the GUI mock's toCustom). The secret columns are set by saveSecret.
func customRow(id string, in feedInput, created time.Time) sourceRow {
	r := sourceRow{ID: id, Name: in.Name, Kind: in.Kind, Format: in.Parser.Format, URL: in.URL, Enabled: in.Enabled, IntervalHours: DefaultCustomHours,
		Auth: in.Auth.Type, Parser: &in.Parser, CreatedAt: created, Status: "never"}
	switch in.Auth.Type {
	case AuthHeader:
		r.HeaderName = in.Auth.HeaderName
	case AuthBasic:
		u := strings.TrimSpace(*in.Auth.Username)
		r.Username = &u
	}
	return r
}

// saveSecret stores the credential of a custom feed through core/secrets and fills the secret columns of r.
// It returns the id of a secret to delete after the row stopped pointing at it (auth switched to none).
func (s *Service) saveSecret(ctx context.Context, tx *sql.Tx, prev *sourceRow, in feedInput, r *sourceRow) (drop *string, err error) {
	switch {
	case in.Auth.Type == AuthNone:
		if prev != nil {
			drop = prev.SecretID
		}
	case in.Auth.Secret != nil && prev != nil && prev.SecretID != nil:
		l4, err := s.Secrets.Replace(ctx, tx, *prev.SecretID, secretPurpose, []byte(*in.Auth.Secret), true)
		if err != nil {
			return nil, fmt.Errorf("feeds: replace secret: %w", err)
		}
		r.SecretID, r.SecretLast4 = prev.SecretID, &l4
	case in.Auth.Secret != nil:
		id, l4, err := s.Secrets.Seal(ctx, tx, secretPurpose, []byte(*in.Auth.Secret), true)
		if err != nil {
			return nil, fmt.Errorf("feeds: seal secret: %w", err)
		}
		r.SecretID, r.SecretLast4 = &id, &l4
	case prev != nil:
		r.SecretID, r.SecretLast4 = prev.SecretID, prev.SecretLast4 // sent empty: keep the stored secret
	}
	return drop, nil
}

// FeedsPostFeedsCustom implements POST /feeds/custom (PRE-5, POST-5).
func (h *FeedHandlers) FeedsPostFeedsCustom(ctx context.Context, req *oas.FeedsPostFeedsCustomReq) (*oas.FeedsPostFeedsCustomCreated, error) {
	p, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	var in feedInput
	if err := into(req, &in); err != nil {
		return nil, err
	}
	var row sourceRow
	err = writeDB(ctx, h.s.DB, func(tx *sql.Tx) error {
		if err := checkCustom(ctx, tx, &in, nil, h.s.boxAddrs()); err != nil {
			return err
		}
		row = customRow(store.NewID("cf"), in, h.s.now())
		if _, err := h.s.saveSecret(ctx, tx, nil, in, &row); err != nil {
			return err
		}
		if err := insertCustom(ctx, tx, row); err != nil {
			return err
		}
		if err := h.s.ensureSchedule(ctx, tx, row.ID, DefaultCustomHours, p.Email); err != nil { // pulls on its default schedule until someone changes it
			return err
		}
		return h.s.Audit.Append(ctx, tx, audit.Entry{User: p.Email, Action: "feeds.add_custom", Target: row.Name, Detail: fmt.Sprintf("%s, %s", row.Kind, row.Format)})
	})
	if err != nil {
		return nil, err
	}
	d, err := h.s.feedDTO(ctx, row, nil)
	if err != nil {
		return nil, err
	}
	return convert[oas.FeedsPostFeedsCustomCreated](d)
}

// FeedsPutFeedsCustomID implements PUT /feeds/custom/{id}. Changing the kind removes what the feed loaded.
func (h *FeedHandlers) FeedsPutFeedsCustomID(ctx context.Context, req *oas.FeedsPutFeedsCustomIDReq, params oas.FeedsPutFeedsCustomIDParams) (*oas.FeedsPutFeedsCustomIDOK, error) {
	p, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	var in feedInput
	if err := into(req, &in); err != nil {
		return nil, err
	}
	var out sourceRow
	err = writeDB(ctx, h.s.DB, func(tx *sql.Tx) error {
		prev, err := sourceTx(ctx, tx, params.ID)
		if errors.Is(err, ErrNotFound) || (err == nil && prev.Builtin) {
			return noSuchFeed()
		}
		if err != nil {
			return err
		}
		if err := checkCustom(ctx, tx, &in, &prev, h.s.boxAddrs()); err != nil {
			return err
		}
		row := customRow(prev.ID, in, prev.CreatedAt)
		drop, err := h.s.saveSecret(ctx, tx, &prev, in, &row)
		if err != nil {
			return err
		}
		if err := updateCustom(ctx, tx, row); err != nil {
			return err
		}
		if drop != nil {
			if err := h.s.Secrets.Delete(ctx, tx, *drop); err != nil {
				return fmt.Errorf("feeds: delete secret: %w", err)
			}
		}
		if prev.Kind != in.Kind {
			if err := purgeLoaded(ctx, tx, prev.ID); err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE feeds_source SET last_fetch = NULL, last_success = NULL, failures = 0, records = NULL, status = 'never', error = NULL WHERE id = ?`, prev.ID); err != nil {
				return fmt.Errorf("feeds: reset pull state: %w", err)
			}
		}
		if err := h.s.Audit.Append(ctx, tx, audit.Entry{User: p.Email, Action: "feeds.edit_custom", Target: row.Name}); err != nil {
			return err
		}
		out, err = sourceTx(ctx, tx, prev.ID)
		return err
	})
	if err != nil {
		return nil, err
	}
	d, err := h.s.feedDTO(ctx, out, nil)
	if err != nil {
		return nil, err
	}
	return convert[oas.FeedsPutFeedsCustomIDOK](d)
}

// FeedsDeleteFeedsCustomID implements DELETE /feeds/custom/{id} (INV-4): the feed, its secret and everything it
// loaded go. A built-in feed answers 404, like the GUI mock.
func (h *FeedHandlers) FeedsDeleteFeedsCustomID(ctx context.Context, params oas.FeedsDeleteFeedsCustomIDParams) error {
	p, err := actor(ctx)
	if err != nil {
		return err
	}
	return writeDB(ctx, h.s.DB, func(tx *sql.Tx) error {
		prev, err := sourceTx(ctx, tx, params.ID)
		if errors.Is(err, ErrNotFound) || (err == nil && prev.Builtin) {
			return apierr.New(http.StatusNotFound, apierr.CodeNotFound, "No such feed (built-in feeds cannot be deleted).")
		}
		if err != nil {
			return err
		}
		if err := deleteCustom(ctx, tx, prev.ID); err != nil {
			return err
		}
		if prev.SecretID != nil {
			if err := h.s.Secrets.Delete(ctx, tx, *prev.SecretID); err != nil {
				return fmt.Errorf("feeds: delete secret: %w", err)
			}
		}
		return h.s.Audit.Append(ctx, tx, audit.Entry{User: p.Email, Action: "feeds.delete_custom", Target: prev.Name})
	})
}

// FeedsPostFeedsParseTest implements POST /feeds/parse-test (S-FEED-5, INV-7): the rules run on the caller's
// sample, or on the built-in sample of the format. It reads and writes nothing: no database, no network.
func (h *FeedHandlers) FeedsPostFeedsParseTest(ctx context.Context, req *oas.FeedsPostFeedsParseTestReq) (*oas.FeedsPostFeedsParseTestOK, error) {
	var in struct {
		Kind   Kind    `json:"kind"`
		Parser Parser  `json:"parser"`
		Sample *string `json:"sample"`
	}
	if err := into(req, &in); err != nil {
		return nil, err
	}
	if err := CheckKindFormat(in.Kind, in.Parser.Format); err != nil {
		return nil, apiError(err)
	}
	if err := CheckParser(in.Kind, in.Parser); err != nil {
		return nil, apiError(err)
	}
	// A sample that was sent counts, even an empty one (0 records, like the GUI mock); only an absent sample
	// means the built-in one.
	text, label, _ := SampleFor(in.Kind, in.Parser.Format)
	if label == "" {
		label = "Sample"
	}
	if in.Sample != nil {
		text = *in.Sample
		if text != "" {
			label = "Your sample"
		}
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	res := Result{Records: []Record{}, Stats: Stats{Reasons: []Reason{}, Rejects: []Reject{}}}
	if text != "" {
		var err error
		if res, err = ParseFeed(ctx, []byte(text), in.Kind, in.Parser); err != nil {
			return nil, apiError(err)
		}
	}
	pre := res.Preview()
	return convert[oas.FeedsPostFeedsParseTestOK](map[string]any{
		"sample": text, "sample_label": label, "columns": FieldIDs(in.Kind), "records": pre.Records,
		"accepted": res.Accepted, "rejected": res.Rejected, "reasons": res.Reasons, "rejects": res.Rejects, "truncated": res.Truncated,
	})
}

// FeedsPostFeedsSourcesIDFetch implements POST /feeds/sources/{id}/fetch (INV-8): pull the feed now, straight from
// its source. A feed that is off is 409 feed_disabled; a pull that fails is a 200 with status error on the feed.
func (h *FeedHandlers) FeedsPostFeedsSourcesIDFetch(ctx context.Context, params oas.FeedsPostFeedsSourcesIDFetchParams) (*oas.FeedsPostFeedsSourcesIDFetchOK, error) {
	p, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	var row sourceRow
	if h.s.busy(params.ID) { // a pull is running: say how far it got instead of starting or waiting for another
		row, err = h.s.st.source(ctx, params.ID)
	} else {
		row, err = h.s.pull(ctx, params.ID, p.Email)
	}
	switch {
	case errors.Is(err, ErrNotFound):
		return nil, noSuchFeed()
	case errors.Is(err, ErrFeedDisabled):
		return nil, apierr.New(http.StatusConflict, "feed_disabled", "Turn the feed on before fetching it.")
	case errors.As(err, new(*TooSoonError)):
		return nil, apierr.New(http.StatusConflict, "fetch_too_soon", err.Error())
	case err != nil:
		return nil, err
	}
	d, err := h.s.feedDTO(ctx, row, nil)
	if err != nil {
		return nil, err
	}
	return convert[oas.FeedsPostFeedsSourcesIDFetchOK](d)
}

// FeedsPostFeedsFetchAll implements POST /feeds/fetch-all (202): every feed that is on and not up to date is asked for; each is pulled
// at its lane's next turn.
func (h *FeedHandlers) FeedsPostFeedsFetchAll(ctx context.Context) (*oas.FeedsPostFeedsFetchAllAccepted, error) {
	p, err := actor(ctx)
	if err != nil {
		return nil, err
	}
	n, skipped, err := h.s.FetchAll(ctx, p.Email)
	if err != nil {
		return nil, err
	}
	return convert[oas.FeedsPostFeedsFetchAllAccepted](map[string]any{"requested": n, "skipped": skipped})
}

// FeedsGetFeedsReadiness implements GET /feeds/readiness: whether the data findings need is on the box yet (Service.Readiness).
func (h *FeedHandlers) FeedsGetFeedsReadiness(ctx context.Context) (*oas.FeedsGetFeedsReadinessOK, error) {
	r, err := h.s.Readiness(ctx)
	if err != nil {
		return nil, err
	}
	return convert[oas.FeedsGetFeedsReadinessOK](r)
}
