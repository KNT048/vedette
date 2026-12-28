package learn_test

import (
	"slices"
	"strings"
	"testing"

	"github.com/knt048/vedette/modules/logs/learn"
)

// All of what stands where a name goes is found, however a device writes the field: a password that was typed there must not leave the box in
// part. What the device says itself, an outcome or a flag, is no name.
func TestNamesInFindsAllOfWhatStandsWhereANameGoes(t *testing.T) {
	for line, want := range map[string][]string{
		// key=value
		`gated: act=shut who=Tr0ub4dor&3 peer=45.9.1.1`:                             {"Tr0ub4dor&3"},
		`gated: cat=vpn act=shut srcuser=Hunter2Pass! peer=45.9.1.1`:                {"Hunter2Pass!"},
		`gated: dstuser=Winter2026x TargetUserName=Tr0ubA ok=0`:                     {"Winter2026x", "Tr0ubA"},
		`gated: who=Winter;2024! peer=45.9.1.1`:                                     {"Winter;2024!"},
		`gated: who=Pa<ss>w0rd peer=45.9.1.1`:                                       {"Pa<ss>w0rd"},
		`gated: who=Summer,123 peer=45.9.1.1`:                                       {"Summer,123"},
		`gated: user=anna,src=45.9.1.1,result=fail`:                                 {"anna"},
		`gated: user=anna; src=45.9.1.1; result=fail`:                               {"anna"},
		`gated|user=anna|src=45.9.1.1|result=fail`:                                  {"anna"},
		`gated: user="Correct Horse Battery" src=45.9.1.1`:                          {"Correct Horse Battery"},
		`gated: user=Correct Horse Battery src=45.9.1.1`:                            {"Correct Horse Battery"},
		`gated: user=anna logged in from=45.9.1.1`:                                  {"anna"},
		`gated: user=anna 192.0.2.7 via=web`:                                        {"anna"},
		`gated: user='it"s me' src=45.9.1.1`:                                        {`it"s me`},
		`gated: user_name=eve operator=eve!zoe`:                                     {"eve", "eve!zoe"},
		`gated: user=anna@acme.example, from 45.9.1.1`:                              {"anna@acme.example"},
		`gated: user=OFFICE\anna src=45.9.1.1`:                                      {`OFFICE\anna`},
		`gated: login denied user=anna`:                                             {"anna"},
		`gated: user=mọt_cái src=45.9.1.1`:                                          {"mọt_cái"},
		`gated: password accepted (user=anna) from 45.9.1.1`:                        {"anna"},
		`gated: users=3 user=45.9.1.1 username=admin`:                               {"admin"},
		`gated: uid=0 admin=true login=failed user=unknown account=locked`:          nil,
		`gated: evt=login: denied`:                                                  nil,
		`gated: evt=login name=zoe peer=45.9.1.1`:                                   {"zoe"},
		`gated: name=lan-to-wan user=zoe`:                                           {"zoe"},
		`gated: name=login_failed peer=45.9.1.1`:                                    nil,
		`gated: guid=5e2a uuid=77aa hostname=pc-7 nologin=5`:                        nil,
		`gated: Lease for host zoe renewed`:                                         nil,
		`sshd: failure; logname= uid=0 euid=0 tty= ruser= rhost=45.9.1.1  user=zoe`: {"zoe"}, // empty fields: the address stays
		`gated: user="N/A" xauthuser="zoe" unauthuser=(null)`:                       {"zoe"},
		`gated: uid=1000 userid=77 users=12 user=1234567`:                           {"1234567"},
		`gated: group = OPS user = zoe: session refused`:                            {"zoe"},
		`gated: user=zoe; Command is save,mode=1`:                                   {"zoe"},
		`gated: device_name="FW-1" session_uid=7bd596c9 tenant_name=Owner x=1`:      nil,
		`gated: user=a=b=c src=45.9.1.1`:                                            {"a=b=c"},
		`gated: user "S3cret pw" turned away at 45.9.1.1`:                           {"S3cret pw"},
		`gated: Group <VPN> User <S3cret> IP <45.9.1.1> turned away`:                {"S3cret"},
		`Users: Tr0ub4dor, Source IP: 45.9.1.1, Computer name: pc-7`:                {"Tr0ub4dor"},
		`WEB/5/LOGIN: zoe@acme.example logged in from 45.9.1.1`:                     {"zoe@acme.example"},
		`imap-login: Disconnected (auth failed): user=<zoe@acme.example>`:           {"zoe@acme.example"},
		`{\'status\': 2, \'user\': \'zoe\'}`:                                        {"zoe"},
		// what people type for a password is no word of the device's
		`gated: login failed user=Welcome@1 src=45.9.1.1`:              {"Welcome@1"},
		`gated: login failed user=Password1 login=Admin@1 acct=true`:   {"Password1", "Admin@1"},
		`gated: login failed user="Pass-1" who=password uid=Welcome`:   {"Pass-1", "password", "Welcome"},
		`gated: login=pass user=zoe src=45.9.1.1`:                      {"zoe"},
		`gated: login=logged_out admin=yes user=New-Password`:          {"New-Password"},
		`vsftpd: [zoe] FAIL LOGIN: Client "45.9.1.1"`:                  nil,
		`gated: user="---" account=<unknown> login="*****" name: ;`:    nil,
		`gated: message="User 'zoe' turned away" user=admin "logid=7"`: {"zoe", "admin"},
		// a letter with another length in small letters
		`Login failed. İ User: Hunter2pw from 45.9.1.1`:                    {"Hunter2pw"},
		`logon failed TargetUserName=Hunter2pw site=İstanbul src=45.9.1.1`: {"Hunter2pw"},
		// several words without quotes, up to where the device marks the end
		`Login failed. User: Correct Horse Battery, IP: 45.9.1.1`: {"Correct Horse Battery"},
		"Account Name:\t\tTran Van An\t\tAccount Domain:\t\tCORP": {"Tran Van An"},
		`filterlog: login failed;user:Hunter2 pw;ip:45.9.1.1`:     {"Hunter2 pw"},
		`gated: User: zoe logged command: show run`:               {"zoe"},
		`gated: auth failed user=zoe from 45.9.1.1`:               {"zoe"},
		// "key: value" and sentences with a field in them
		`evt: login_bad usr: S3cret! src: 45.9.1.1`:                         {"S3cret!"},
		`login: <hess@lol.fr> from 45.9.1.1, user: [zoe]`:                   {"hess@lol.fr", "zoe"},
		`An account failed. User Name: Tr0ub4dor Source: 45.9.1.1`:          {"Tr0ub4dor"},
		`An account failed. Account Name: Tr0ub4dor Account Domain: OFFICE`: {"Tr0ub4dor"},
		`<Data Name='TargetUserName'>S3cret pw</Data>`:                      {"S3cret pw"},
		`<User>anna</User><Ip>45.9.1.1</Ip>`:                                {"anna"},
		// JSON
		`{"event":"login","user":"pass phrase, with: signs","ip":"45.9.1.1","ok":true}`: {"pass phrase, with: signs"},
		`{"srcUser":"P@ss,w0rd","ok":false}`:                                            {"P@ss,w0rd"},
		`{"user":"a\"b","ok":false}`:                                                    {`a\"b`},
		`{"user":{"name":"anna","id":7},"ip":"45.9.1.1"}`:                               {"anna"},
		`{"admin":true,"name":"session.open","principal":{"name":"anna"}}`:              {"anna"},
		`{"msg":"{\"user\":\"S3cret pw\",\"ip\":\"45.9.1.1\"}"}`:                        {"S3cret pw"},
		// CEF and LEEF: a value goes on up to the next field
		`CEF:0|Brill|Portal|4.2|101|Login failed|3|suser=Xy 2 secret src=45.9.1.1`:            {"Xy 2 secret"},
		"LEEF:1.0|Brill|Portal|4.2|101|usrName=Xy 2, secret\tsrc=45.9.1.1\tauthResult=failed": {"Xy 2, secret"},
	} {
		if got := learn.NamesIn(line); !slices.Equal(got, want) {
			t.Errorf("%s\ngives %q, want %q", line, got, want)
		}
	}
}

func FuzzNamesInAreOfTheLine(f *testing.F) {
	for _, line := range []string{`user=`, `user="`, `user='a`, `"user":"a\"`, `<User>a</User`, `user=\`, `user=\"`, `CEF:0|a|b|c|1|n|3|suser=`, "login\u0130: a", `name='user'>`, `user <`, "usr:\t"} {
		f.Add(line)
	}
	f.Fuzz(func(t *testing.T, line string) {
		for _, v := range learn.NamesIn(line) {
			if v == "" || !strings.Contains(line, v) {
				t.Errorf("%q does not stand in %q", v, line)
			}
		}
	})
}
