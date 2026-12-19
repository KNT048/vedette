package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"go/ast"
	"go/parser"
	"go/token"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/knt048/vedette/internal/release"
)

// blob writes content as <dir>/<sha256 hex> and returns "sha256:<hex>".
func blob(t *testing.T, dir, content string) string {
	t.Helper()
	h := sha256.Sum256([]byte(content))
	x := hex.EncodeToString(h[:])
	if err := os.WriteFile(filepath.Join(dir, x), []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return "sha256:" + x
}

func TestSignedDocumentsVerifyWithTheProductionVerifiers(t *testing.T) {
	keyDir, blobs := t.TempDir(), t.TempDir()
	if err := cmdKeys([]string{"-out", keyDir, "-repo", "/repo"}); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{"minisign-active.seed", "cosign.key", "overlay.json", "keys_prod.go"} {
		st, err := os.Stat(filepath.Join(keyDir, f))
		if err != nil || st.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", f, st, err)
		}
	}
	gen, _ := os.ReadFile(filepath.Join(keyDir, "keys_prod.go")) //nolint:gosec // the test's own temp folder
	if !strings.Contains(string(gen), "return \"RW") || strings.Contains(string(gen), "PRIVATE") {
		t.Fatal("generated source must hold public keys only")
	}
	ks, err := loadKeySet(keyDir)
	if err != nil {
		t.Fatal(err)
	}
	// the test build trusts the real release key as its backup (packs and the community feed verify), never the throwaway backup
	rel, _, _ := release.EmbeddedMinisignKeys()
	if !strings.Contains(string(gen), strconv.Quote(rel)) || strings.Contains(string(gen), strconv.Quote(minisignPub(ks.backupID, ks.backup.Public().(ed25519.PublicKey)))) {
		t.Fatal("generated source must hold the release key in the backup slot")
	}
	core := blob(t, blobs, `{"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[]}`)
	spec := signSpec{keys: ks, version: "0.0.1-test.1", platform: "linux/amd64", blobs: blobs, images: map[string]string{"core": core},
		now: time.Now().UTC().Truncate(time.Second), releaseURL: "https://github.com/KNT048/vedette/releases/download/v0.0.1-test.1"}
	idx, idxSig, man, manSig, err := spec.build()
	if err != nil {
		t.Fatal(err)
	}
	if err := spec.check(idx, idxSig, man, manSig); err != nil {
		t.Fatal(err)
	}
	// the keys of this build (the real release keys) must NOT verify the same documents
	if prod, err := release.Embedded(); err == nil {
		if _, err := release.VerifyIndex(idx, idxSig, prod, nil); err == nil {
			t.Fatal("documents signed by throwaway keys verified under this build's keys")
		}
	}
	// another key set does not verify them
	other, _ := newKeySet()
	spec.keys = other
	if err := spec.check(idx, idxSig, man, manSig); err == nil {
		t.Fatal("documents signed by one throwaway key set verified under another")
	}
}

func TestRegistryServesByDigestOnly(t *testing.T) {
	dir := t.TempDir()
	m := blob(t, dir, `{"mediaType":"application/vnd.docker.distribution.manifest.list.v2+json"}`)
	b := blob(t, dir, "layer")
	srv := httptest.NewServer(registryHandler(dir))
	defer srv.Close()
	client := &http.Client{Timeout: 10 * time.Second}
	// get returns the status line and headers; the body is closed before it returns
	type reply struct {
		StatusCode int
		Status     string
		Header     http.Header
	}
	get := func(method, path string) reply {
		req, _ := http.NewRequestWithContext(t.Context(), method, srv.URL+path, http.NoBody)
		r, err := client.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = r.Body.Close() }()
		return reply{r.StatusCode, r.Status, r.Header}
	}
	if r := get("GET", "/v2/"); r.StatusCode != 200 {
		t.Fatal(r.Status)
	}
	r := get("HEAD", "/v2/knt048/vedette-core/manifests/"+m)
	if r.StatusCode != 200 || r.Header.Get("Content-Type") != "application/vnd.docker.distribution.manifest.list.v2+json" || r.Header.Get("Docker-Content-Digest") != m {
		t.Fatalf("manifest: %s %v", r.Status, r.Header)
	}
	if r := get("GET", "/v2/x/blobs/"+b); r.StatusCode != 200 || r.Header.Get("Content-Type") != "application/octet-stream" {
		t.Fatal(r.Status)
	}
	for _, p := range []string{"/v2/x/manifests/latest", "/v2/x/blobs/sha256:" + strings.Repeat("0", 64), "/v2/x/blobs/sha256:../../etc/passwd", "/v2/x/blobs/sha256:" + strings.Repeat("A", 64)} {
		if r := get("GET", p); r.StatusCode != 404 {
			t.Fatalf("%s: %s", p, r.Status)
		}
	}
	if r := get("DELETE", "/v2/x/blobs/"+b); r.StatusCode != 405 {
		t.Fatalf("delete: %s", r.Status)
	}
	if err := cmdServe([]string{"-dir", dir, "-listen", "0.0.0.0:1"}); err == nil {
		t.Fatal("a non-loopback listen address was accepted")
	}
}

// A folder that holds keys keeps them (KEYS=<dir>, #469): the second `keys` run writes the same public keys.
func TestKeysReusedInAFolder(t *testing.T) {
	dir := t.TempDir()
	repo := t.TempDir()
	read := func() string {
		b, err := os.ReadFile(filepath.Join(dir, "keys_prod.go")) //nolint:gosec // a temp folder of this test
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	if err := cmdKeys([]string{"-out", dir, "-repo", repo}); err != nil {
		t.Fatal(err)
	}
	first := read()
	if err := cmdKeys([]string{"-out", dir, "-repo", repo}); err != nil {
		t.Fatal(err)
	}
	if read() != first {
		t.Fatal("the second run made new keys")
	}
	if st, err := os.Stat(filepath.Join(dir, "minisign-active.seed")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("private key: %v %v", st, err)
	}
}

func TestReleaseHandlerLayout(t *testing.T) {
	dir := t.TempDir()
	for _, n := range []string{"index.json", "release-manifest.json", "vedette-host_0.0.1-test.2_amd64.deb", "SHA256SUMS", "install.sh"} {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(n), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	srv := httptest.NewServer(releaseHandler(dir, registryHandler(t.TempDir())))
	defer srv.Close()
	code := func(path string) int {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, srv.URL+path, http.NoBody)
		r, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = r.Body.Close()
		return r.StatusCode
	}
	for path, want := range map[string]int{
		"/release/index/index.json":                                  200,
		"/release/v0.0.1-test.2/release-manifest.json":               200,
		"/release/v0.0.1-test.2/vedette-host_0.0.1-test.2_amd64.deb": 200,
		"/release/v0.0.1-test.2/index.json":                          404, // index only under index/
		"/release/index/release-manifest.json":                       404,
		"/release/v1.0.0/release-manifest.json":                      404, // not a -test. version
		"/release/v0.0.1-test.2/SHA256SUMS":                          404,
		"/release/v0.0.1-test.2/install.sh":                          404,
		"/release/v0.0.1-test.2/../../etc/passwd":                    404,
		"/release/index/index.json.minisig":                          404, // not in the folder
		"/v2/":                                                       200,
	} {
		if got := code(path); got != want {
			t.Errorf("%s: %d, want %d", path, got, want)
		}
	}
	if err := cmdServe([]string{"-dir", dir, "-listen", "172.30.77.1:1"}); err == nil {
		t.Fatal("a private address without -releases was accepted")
	}
	if err := cmdServe([]string{"-dir", dir, "-releases", dir, "-listen", "8.8.8.8:1"}); err == nil {
		t.Fatal("a public address was accepted")
	}
}

// The generated replacement defines every function the file it replaces defines, so a test build compiles whatever keys_prod.go gains
// (a test build failed when keys_prod.go gained the feed keys and the replacement did not).
func TestGeneratedKeysDefineWhatKeysProdDefines(t *testing.T) {
	dir := t.TempDir()
	if err := cmdKeys([]string{"-out", dir, "-repo", t.TempDir()}); err != nil {
		t.Fatal(err)
	}
	funcs := func(path string) map[string]bool {
		f, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]bool{}
		for _, d := range f.Decls {
			if fd, ok := d.(*ast.FuncDecl); ok {
				out[fd.Name.Name] = true
			}
		}
		return out
	}
	gen := funcs(filepath.Join(dir, "keys_prod.go"))
	for name := range funcs(filepath.Join("..", "..", "internal", "release", "keys_prod.go")) {
		if !gen[name] {
			t.Errorf("the generated keys_prod.go does not define %s", name)
		}
	}
}
