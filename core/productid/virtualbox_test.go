package productid

import "testing"

// Windows names VirtualBox with and without "VM".
func TestResolve_VirtualBoxWindowsNames(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"Oracle VM VirtualBox 7.0.20", "Oracle VirtualBox 7.2.14"} {
		if p, ok := Resolve(Windows, name, "", ""); !ok || p.Key != "oracle|virtualbox" {
			t.Errorf("%s: %q %v", name, p.Key, ok)
		}
	}
}
