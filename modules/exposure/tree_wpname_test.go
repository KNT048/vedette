package exposure

import "testing"

// A WordPress component's issues follow their name when the name becomes a target of its own, like the other issues of a page.
func TestIssueNameOfWordPressKeys(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		e    IssueEngine
		key  string
		want string
	}{
		{EngineSurface, "wp:plugin:wp-file-manager@shop.example.com", "shop.example.com"},
		{EngineSurface, "wp:core@shop.example.com:8443", "shop.example.com"},
		{EngineMatch, "CVE-2020-25213@wp:plugin:wp-file-manager@Shop.Example.com", "shop.example.com"},
		{EngineMatch, "CVE-2020-25213@wp:plugin:wp-file-manager@203.0.113.7:8888", ""},
		{EngineMatch, "CVE-2020-25213", ""},
	} {
		if got := issueName(c.e, c.key); got != c.want {
			t.Errorf("issueName(%s, %q) = %q, want %q", c.e, c.key, got, c.want)
		}
	}
}
