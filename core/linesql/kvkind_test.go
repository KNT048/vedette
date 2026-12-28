package linesql_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/knt048/vedette/core/linesql"
)

func TestKV(t *testing.T) {
	for _, c := range []struct {
		text, key string
		i         int64
		want      string
		ok        bool
	}{
		{`user=bob ip=1.2.3.4`, "user", 1, "bob", true},
		{`user="bob smith" x`, "user", 1, "bob smith", true},
		{`user='a b'`, "user", 1, "a b", true},
		{`user="a \"b\" c"`, "user", 1, `a "b" c`, true},
		{`{"user":"bob","n": 7}`, "user", 1, "bob", true},
		{`{"user" : "bob","n": 7}`, "n", 1, "7", true},
		{`user: bob, group: x`, "user", 1, "bob", true},
		{`srcuser=a user=b`, "user", 1, "b", true},
		{`src-ip=1 ip=2`, "ip", 1, "2", true},
		{`a=1 a=2 a=3`, "a", 3, "3", true},
		{`a="a=9" a=2`, "a", 2, "2", true},
		{`a=[::1] b=(x y)`, "a", 1, "[::1]", true},
		{`{a=1}`, "a", 1, "1", true},
		{`user= x`, "user", 1, "", true},
		{`user="open`, "user", 1, "open", true},
		{`User=bob`, "user", 1, "", false},
		{`user bob`, "user", 1, "", false},
		{`a=1`, "a", 2, "", false},
		{`a=1`, "", 1, "", false},
		{`user`, "user", 1, "", false},
	} {
		got, ok := linesql.KV(c.text, c.key, c.i)
		if got != c.want || ok != c.ok {
			t.Errorf("kv(%q, %q, %d) = %q %v, want %q %v", c.text, c.key, c.i, got, ok, c.want, c.ok)
		}
	}
}

func TestKind(t *testing.T) {
	// Lines of one group have one kind; lines of different groups do not.
	groups := [][]string{
		{
			`Dec 24 10:00:01 host1 sshd[812]: Failed password for * from 198.51.100.4 port 4222 ssh2`,
			`Dec  4 09:12:44 host2 sshd[9]: Failed password for * from fd00::1 port 51000 ssh2`,
		},
		{`Dec 24 10:00:01 host1 sshd[812]: Accepted publickey for * from 10.0.0.9 port 4222 ssh2`},
		{
			`date=2026-12-24 time=10:00:00 type="event" subtype="vpn" action="ssl-login-fail" user="bob" remip=203.0.113.7 msg="SSL user failed"`,
			`date=2026-11-02 time=23:59:59 type="event" subtype="vpn" action="ssl-login-fail" user="alice.w" remip=10.1.1.1 msg="SSL user failed"`,
		},
		{`date=2026-12-24 time=10:00:00 type="event" subtype="vpn" action="tunnel-up" user="bob" remip=203.0.113.7 msg="SSL tunnel"`},
		{
			`{"event":"login","user":"bob","ip":"1.2.3.4","session":"9f86d081884c7d65","id":17}`,
			`{"event":"login","user":"carol","ip":"2001:db8::7","session":"2c26b46b68ffc68f","id":4}`,
		},
		{`{"event":"logout","user":"bob","ip":"1.2.3.4","session":"9f86d081884c7d65","id":17}`},
		{
			`DHCPACK on 192.168.1.20 to 00:1a:2b:3c:4d:5e via eth0`,
			`DHCPACK on 10.0.0.2 to aa:bb:cc:dd:ee:ff via eth1`,
		},
		{
			`2026-12-24T10:00:00.123+07:00 kernel: request 550e8400-e29b-41d4-a716-446655440000 took 15ms from 10.0.0.1:443`,
			`2026-01-02T01:02:03Z kernel: request 6ba7b810-9dad-11d1-80b4-00c04fd430c8 took 2000ms from [fe80::1]:8080`,
		},
	}
	seen := map[string]int{}
	for i, g := range groups {
		for _, line := range g {
			k := linesql.Kind(line)
			if j, ok := seen[k]; ok && j != i {
				t.Errorf("groups %d and %d share the kind %q", j, i, k)
			}
			if k != linesql.Kind(g[0]) {
				t.Errorf("group %d: %q has the kind %q, the first has %q", i, line, k, linesql.Kind(g[0]))
			}
			seen[k] = i
		}
		t.Log(linesql.Kind(g[0]))
	}
	if k := linesql.Kind(strings.Repeat("word é ", 100)); utf8.RuneCountInString(k) > linesql.MaxKind {
		t.Errorf("%d runes", utf8.RuneCountInString(k))
	}
}

func FuzzKV(f *testing.F) {
	f.Add(`user="a\" b" k: v {"k":1}`, "k", int64(2))
	f.Add(`a=[(`, "a", int64(1))
	f.Fuzz(func(t *testing.T, text, key string, i int64) {
		if v, ok := linesql.KV(text, key, i); ok && len(v) > len(text) {
			t.Fatalf("value longer than the text: %q", v)
		}
	})
}

func FuzzKind(f *testing.F) {
	f.Add(`Dec 24 10:00:01 sshd[1]: "a" 'b' k=v 10.0.0.1:2 fd00::1`)
	f.Add(`"\`)
	f.Fuzz(func(t *testing.T, line string) {
		k := linesql.Kind(line)
		if !utf8.ValidString(k) || utf8.RuneCountInString(k) > linesql.MaxKind {
			t.Fatalf("bad kind %q", k)
		}
	})
}
