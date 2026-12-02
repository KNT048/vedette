package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode"

	"github.com/knt048/vedette/core/communityfeed"
)

// Limits of what the aggregator reads from the submissions branch. The relay accepts a body of at most communityfeed.MaxBody and
// writes it again indented, so a file is a little larger than the body it came from.
const (
	maxSubmissionFile = 4 * communityfeed.MaxBody
	maxSubmissionDirs = 200_000 // files looked at under the submissions directory
	maxJSONDepth      = 16
)

// boxVersionRE is the relay's rule for box_version (communityfeed's encoder writes "dev" for anything else).
var boxVersionRE = regexp.MustCompile(`^[0-9A-Za-z.+_-]{1,32}$`)

// dayPathRE is where the relay writes a submission: YYYY/MM/DD/<contributor>-<8 hex digits>.json under the submissions directory.
var dayPathRE = regexp.MustCompile(`^([0-9]{4})/([0-9]{2})/([0-9]{2})/[^/]+\.json$`)

// shape is the set of keys a JSON value may have: an object with exactly the keys of fields (matched case-sensitively), or an
// array of elem. A nil shape is not checked here (a scalar, or an array element checked on its own later).
type shape struct {
	fields map[string]*shape
	elem   *shape
}

// shapeOf is the shape of a Go type as encoding/json writes it: the json tag names of a struct's fields (embedded structs flattened).
func shapeOf(t reflect.Type) *shape {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	switch t.Kind() {
	case reflect.Struct:
		s := &shape{fields: map[string]*shape{}}
		addFields(s, t)
		return s
	case reflect.Slice, reflect.Array:
		if t.Elem().Kind() == reflect.Uint8 {
			return nil
		}
		return &shape{elem: shapeOf(t.Elem())}
	default:
		return nil
	}
}

func addFields(s *shape, t reflect.Type) {
	for f := range t.Fields() {
		name, _, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" || !f.IsExported() && !f.Anonymous {
			continue
		}
		if f.Anonymous && name == "" && f.Type.Kind() == reflect.Struct {
			addFields(s, f.Type)
			continue
		}
		if name == "" {
			name = f.Name
		}
		s.fields[name] = shapeOf(f.Type)
	}
}

var (
	claimShape      = shapeOf(reflect.TypeFor[communityfeed.Claim]())
	submissionShape = &shape{fields: map[string]*shape{"schema": nil, "contributor": nil, "box_version": nil, "claims": {}}}
)

// checkKeys reads one JSON document and refuses a key its shape does not have, in any letter case other than its own (encoding/json
// would match "CVE" to "cve"; the relay does not), a key given twice, nesting deeper than maxJSONDepth and anything after the value.
func checkKeys(data []byte, s *shape) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := scanKeys(dec, s, 0); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("data after the JSON value")
	}
	return nil
}

func scanKeys(dec *json.Decoder, s *shape, depth int) error {
	if depth > maxJSONDepth {
		return errors.New("nested too deep")
	}
	tok, err := dec.Token()
	if err != nil {
		return errors.New("not valid JSON")
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		seen := map[string]bool{}
		for dec.More() {
			kt, err := dec.Token()
			if err != nil {
				return errors.New("not valid JSON")
			}
			key, _ := kt.(string)
			var child *shape
			if s != nil && s.fields != nil {
				c, known := s.fields[key]
				if !known {
					return fmt.Errorf("unknown field %s", printable(key))
				}
				child = c
			}
			if seen[key] && s != nil && s.fields != nil { // an object of no shape here is checked on its own later (a claim)
				return fmt.Errorf("field %s given twice", printable(key))
			}
			seen[key] = true
			if err := scanKeys(dec, child, depth+1); err != nil {
				return err
			}
		}
	case '[':
		var child *shape
		if s != nil {
			child = s.elem
		}
		for dec.More() {
			if err := scanKeys(dec, child, depth+1); err != nil {
				return err
			}
		}
	}
	if _, err := dec.Token(); err != nil { // the closing delimiter
		return errors.New("not valid JSON")
	}
	return nil
}

// printable is a name from untrusted data as an error message may carry it: quoted, printable characters only, at most 40.
func printable(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return '?'
	}, s)
	return fmt.Sprintf("%q", communityfeed.Clip(s, 40))
}

// decodeStrict decodes data into v with unknown fields refused (the keys were checked with checkKeys first).
func decodeStrict(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var te *json.UnmarshalTypeError
		if errors.As(err, &te) && te.Field != "" {
			return fmt.Errorf("field %s has the wrong type", printable(te.Field))
		}
		if errors.As(err, &te) {
			return errors.New("a value of the wrong type")
		}
		return errors.New("not valid JSON for its schema")
	}
	return nil
}

// decodeClaim reads one claim of a submission: its keys exactly the schema's, then Claim.Validate (the relay's rules, then the scheme
// known and the bounds canonical), then communityfeed.NamesBound (every bound named by the quote).
func decodeClaim(raw json.RawMessage) (communityfeed.Claim, error) {
	var c communityfeed.Claim
	if err := checkKeys(raw, claimShape); err != nil {
		return c, err
	}
	if err := decodeStrict(raw, &c); err != nil {
		return c, err
	}
	if err := c.Validate(); err != nil {
		return c, validationError(err)
	}
	if !communityfeed.NamesBound(c) {
		return c, errors.New(errNotNamed)
	}
	return c, nil
}

// errNotNamed is the reason of a claim whose quote does not name its bounds (communityfeed.NamesBound).
const errNotNamed = "bounds: not named by the quote"

// validationError is a validation failure as the relay names it: the message without the package's prefix.
func validationError(err error) error {
	return errors.New(strings.TrimPrefix(err.Error(), communityfeed.ErrInvalid.Error()+": "))
}

// submitted is one valid claim of a submission, with who sent it and when.
type submitted struct {
	communityfeed.Claim
	contributor string
	month       string // the month of the relay's day directory ("2026-11"): a contributor id is one box only within one month
	day         string // the relay's day directory ("2026-11-28"), "unknown" outside that layout
	file        string // the file's path under the submissions directory
	index       int    // the claim's place in the file
}

// rejection is one file or claim that was not read, and why.
type rejection struct {
	file       string
	index      int // -1: the whole file
	withdrawal bool
	reason     string
}

// submissions is everything read from the submissions directory.
type submissions struct {
	files       int
	claims      []submitted
	withdrawals []*withdrawal // from the maintainer's directory only
	rejected    []rejection
	badFiles    int
}

// readSubmissions reads every JSON file under dir, in path order. A file or a claim that fails is skipped and listed, never fatal;
// only a directory that cannot be listed at all is an error. maintainer: dir is the feed maintainer's own directory, which holds
// withdrawal files only (WithdrawalSchema); a withdrawal file anywhere else is refused.
func readSubmissions(dir string, maintainer bool) (submissions, error) {
	var out submissions
	paths, rejected, err := jsonFiles(dir)
	out.rejected = rejected
	if err != nil {
		return out, fmt.Errorf("reading the submissions: %w", err)
	}
	for _, p := range paths {
		out.files++
		name := rel(dir, p)
		f, err := readSubmissionFile(p, name, maintainer)
		if err != nil {
			out.badFiles++
			out.rejected = append(out.rejected, rejection{file: name, index: -1, reason: err.Error()})
			continue
		}
		out.claims = append(out.claims, f.claims...)
		out.withdrawals = append(out.withdrawals, f.withdrawals...)
		out.rejected = append(out.rejected, f.rejected...)
	}
	return out, nil
}

// jsonFiles lists the regular .json files under dir, in path order, at most maxSubmissionDirs of them (more is an error). An entry
// that cannot be listed is a rejection; only dir itself not being listable is an error. Symbolic links and other files are not
// followed or read.
func jsonFiles(dir string) ([]string, []rejection, error) {
	var paths []string
	var rejected []rejection
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			if p == dir {
				return err
			}
			rejected = append(rejected, rejection{file: rel(dir, p), index: -1, reason: "could not be read"})
			return nil
		}
		if d.Type().IsRegular() && strings.HasSuffix(d.Name(), ".json") {
			if len(paths) >= maxSubmissionDirs {
				return fmt.Errorf("more than %d files", maxSubmissionDirs)
			}
			paths = append(paths, p)
		}
		return nil
	})
	slices.Sort(paths)
	return paths, rejected, err
}

func rel(dir, p string) string {
	if r, err := filepath.Rel(dir, p); err == nil {
		return filepath.ToSlash(r)
	}
	return filepath.ToSlash(p)
}

// fileContent is what one submission file gave.
type fileContent struct {
	claims      []submitted
	withdrawals []*withdrawal
	rejected    []rejection
}

// readCapped reads a file of a directory the command was given, at most maxSubmissionFile bytes.
func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the path comes from listing a directory the command was given
	if err != nil {
		return nil, errors.New("could not be read")
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSubmissionFile+1))
	if err != nil {
		return nil, errors.New("could not be read")
	}
	if len(data) > maxSubmissionFile {
		return nil, fmt.Errorf("larger than %d bytes", maxSubmissionFile)
	}
	return data, nil
}

// schemaOf is the schema a JSON file says it has ("" when it does not read); its keys are checked exactly afterwards.
func schemaOf(data []byte) string {
	var head struct {
		Schema string `json:"schema"`
	}
	if json.Unmarshal(data, &head) != nil {
		return ""
	}
	return head.Schema
}

const (
	errWithdrawalElsewhere = "a withdrawal is read only from the maintainer's own files"
	errMaintainerClaims    = "the maintainer's files hold withdrawals only"
)

// readSubmissionFile reads one file: a withdrawal file of the maintainer's directory, or a submission of the schema this aggregator
// reads (any other schema, an older one included, rejects the whole file).
func readSubmissionFile(path, name string, maintainer bool) (fileContent, error) {
	var out fileContent
	data, err := readCapped(path)
	if err != nil {
		return out, err
	}
	schema := schemaOf(data)
	switch {
	case schema == WithdrawalSchema && !maintainer:
		return out, errors.New(errWithdrawalElsewhere)
	case schema == WithdrawalSchema:
		return readWithdrawalFile(data, name)
	case maintainer:
		return out, errors.New(errMaintainerClaims)
	}
	switch err := checkKeys(data, submissionShape); {
	case err != nil && (schema == communityfeed.Schema || schema == ""): // what is wrong with a file of this schema, or with no schema
		return out, err
	case schema != communityfeed.Schema:
		return out, errors.New("schema") // another schema, an older one included
	}
	var sub struct {
		Schema      string            `json:"schema"`
		Contributor string            `json:"contributor"`
		BoxVersion  string            `json:"box_version"`
		Claims      []json.RawMessage `json:"claims"`
	}
	if err := decodeStrict(data, &sub); err != nil {
		return out, err
	}
	switch {
	case !communityfeed.ValidContributor(sub.Contributor):
		return out, errors.New("contributor")
	case !boxVersionRE.MatchString(sub.BoxVersion):
		return out, errors.New("box_version")
	case len(sub.Claims) == 0:
		return out, errors.New("claims: none")
	case len(sub.Claims) > communityfeed.MaxClaims:
		return out, fmt.Errorf("claims: more than %d", communityfeed.MaxClaims)
	}
	month, day := "unknown", "unknown"
	if m := dayPathRE.FindStringSubmatch(name); m != nil {
		month, day = m[1]+"-"+m[2], m[1]+"-"+m[2]+"-"+m[3]
	}
	for i, raw := range sub.Claims {
		c, err := decodeClaim(raw)
		if err != nil {
			out.rejected = append(out.rejected, rejection{file: name, index: i, reason: err.Error()})
			continue
		}
		out.claims = append(out.claims, submitted{Claim: c, contributor: sub.Contributor, month: month, day: day, file: name, index: i})
	}
	return out, nil
}
