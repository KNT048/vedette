package sensorpassive_test

import (
	"context"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	"github.com/knt048/vedette/core/jobs"
	"github.com/knt048/vedette/core/observe"
	"github.com/knt048/vedette/core/sensorlink"
	"github.com/knt048/vedette/core/store/storetest"
	"github.com/knt048/vedette/modules/core"
	"github.com/knt048/vedette/modules/inventory"
	sp "github.com/knt048/vedette/modules/sensor-passive"
	"github.com/knt048/vedette/modules/sensor-passive/capture"
	"github.com/knt048/vedette/modules/sensor-passive/internal/pktgen"
)

func frames() map[string][]pktgen.Frame {
	return map[string][]pktgen.Frame{"eth0": pktgen.LANDiscovery(), "eth1": pktgen.SpanMetadata()}
}

// sources parses every non-test Go file of the package and of its capture subpackage (all build tags: the Linux file is read too).
func sources(t *testing.T) map[string]*ast.File {
	t.Helper()
	fset := token.NewFileSet()
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	more, err := filepath.Glob("capture/*.go") // the capture half lives in a package of its own
	if err != nil {
		t.Fatal(err)
	}
	files = append(files, more...)
	out := map[string]*ast.File{}
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		af, err := parser.ParseFile(fset, f, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		out[f] = af
	}
	if len(out) < 10 {
		t.Fatalf("found only %d source files", len(out))
	}
	return out
}

// selectors lists the X.Sel pairs used with a package identifier, per file.
func selectors(af *ast.File, pkg string) []string {
	var out []string
	ast.Inspect(af, func(n ast.Node) bool {
		if se, ok := n.(*ast.SelectorExpr); ok {
			if id, ok := se.X.(*ast.Ident); ok && id.Name == pkg {
				out = append(out, se.Sel.Name)
			}
		}
		return true
	})
	return out
}

// INV-1: the capture sends nothing, on any card; the effects on the LAN are the discovery membership (a plain UDP socket that joins
// one group and never sends, binds or reads) and the questions of askTable from the query socket. Checked these ways: the capture
// types have no method but Next and Close, the membership none but Renew and Close, the Asker none but Port, Ask and Close; the
// code uses only receive calls of syscall and x/sys/unix, the membership's calls only in its one file and the query socket's only
// in its one file, where each send is a row of askTable word for word; every other bind is a link-layer bind (the capture
// socket); and no package that could send or listen is imported.
func TestContract_INV1_OnlyMembershipAndQuestionsAreSent(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	checkNeverTransmits(t)
}

func checkNeverTransmits(t *testing.T) {
	t.Helper()
	var _ capture.Source = (*capture.FileSource)(nil) // compile time: FileSource is a Source, and Source is only Next+Close
	for name, c := range map[string]struct {
		typ  reflect.Type
		want []string
	}{
		"FileSource": {reflect.TypeOf(&capture.FileSource{}), []string{"Close", "Next"}},
		"Source":     {reflect.TypeFor[capture.Source](), []string{"Close", "Next"}},
		"Membership": {reflect.TypeFor[capture.Membership](), []string{"Close", "Renew"}},
		"Asker":      {reflect.TypeFor[capture.Asker](), []string{"Ask", "Close", "Port"}},
	} {
		var got []string
		for i := range c.typ.NumMethod() {
			got = append(got, c.typ.Method(i).Name)
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s has methods %v, want exactly %v: no capture type may have a write or send method", name, got, c.want)
		}
	}
	seenMembership, seenAsker := false, false
	for name, af := range sources(t) {
		problems, membership, asker := transmitProblems(name, af)
		for _, p := range problems {
			t.Error(p)
		}
		seenMembership = seenMembership || membership
		seenAsker = seenAsker || asker
	}
	if !seenMembership {
		t.Errorf("%s does not hold the membership any more: update this test", membershipFile)
	}
	if !seenAsker {
		t.Errorf("%s does not send the questions any more: update this test", askerFile)
	}
}

var (
	allowedSyscall = []string{"AF_PACKET", "SOCK_RAW", "SOCK_CLOEXEC", "ETH_P_ALL", "Socket", "Bind", "SockaddrLinklayer",
		"SOL_SOCKET", "SO_RCVTIMEO", "NsecToTimeval", "SetsockoptTimeval", "Recvfrom", "EAGAIN", "EINTR", "Close"}
	// x/sys/unix only for receive-side socket options (the card's promiscuous or all-multicast membership, the kernel filter of the
	// discovery card, skipping the box's own outgoing frames, reading the kernel's drop statistics), so no unsafe pointer is needed
	allowedUnix = []string{"PacketMreq", "PACKET_MR_PROMISC", "PACKET_MR_ALLMULTI", "SetsockoptPacketMreq", "SOL_PACKET", "PACKET_ADD_MEMBERSHIP",
		"SetsockoptInt", "PACKET_IGNORE_OUTGOING", "GetsockoptTpacketStats", "PACKET_STATISTICS",
		"SockFilter", "SockFprog", "SetsockoptSockFprog", "SOL_SOCKET", "SO_ATTACH_FILTER"}
	// the discovery membership, in its one file: an AF_INET datagram socket that joins and leaves 239.255.255.250 and is closed
	membershipFile = filepath.Join("capture", "membership_linux.go")
	membershipUnix = []string{"Socket", "AF_INET", "SOCK_DGRAM", "SOCK_CLOEXEC", "IPMreqn", "SetsockoptIPMreqn", "IPPROTO_IP",
		"IP_ADD_MEMBERSHIP", "IP_DROP_MEMBERSHIP", "Close"}
	// the discovery questions, in their one file: an AF_INET datagram socket bound to the card's address and a port the kernel
	// picks, sending the constant questions of askTable, each to the address written in its call, never read
	askerFile = filepath.Join("capture", "asker_linux.go")
	askerUnix = []string{"Socket", "AF_INET", "SOCK_DGRAM", "SOCK_CLOEXEC", "SetsockoptInt", "SOL_SOCKET", "SO_RCVBUF", "Bind",
		"SockaddrInet4", "IPMreqn", "SetsockoptIPMreqn", "IPPROTO_IP", "IP_MULTICAST_IF", "IP_MULTICAST_TTL", "IP_MULTICAST_LOOP",
		"Getsockname", "Sendto", "Close"}
	// guardedImports are checked by their package name, so they may not be imported under another name, or with a dot (which would
	// hide every call from the selector checks).
	guardedImports = map[string]string{"syscall": "syscall", "golang.org/x/sys/unix": "unix", "net": "net", "os": "os"}
)

// transmitProblems is checkNeverTransmits for one file: what it finds wrong, whether the file holds the membership and whether
// it sends the questions.
func transmitProblems(name string, af *ast.File) (problems []string, membership, asker bool) {
	bad := func(format string, args ...any) { problems = append(problems, fmt.Sprintf(format, args...)) }
	for _, imp := range af.Imports {
		path := strings.Trim(imp.Path.Value, `"`)
		switch {
		case slices.Contains([]string{"net/http", "net/rpc", "net/smtp", "net/textproto", "crypto/tls", "os/exec"}, path),
			strings.HasPrefix(path, "golang.org/x/net/"):
			bad("%s imports %s: the module must not be able to talk to a network", name, path)
		case guardedImports[path] != "" && imp.Name != nil && imp.Name.Name != guardedImports[path]:
			bad("%s imports %s as %q: these packages are checked by name and must keep it", name, path, imp.Name.Name)
		}
	}
	for _, s := range selectors(af, "syscall") {
		if !slices.Contains(allowedSyscall, s) {
			bad("%s uses syscall.%s: only the receive-side calls are allowed", name, s)
		}
	}
	for _, s := range selectors(af, "unix") {
		switch {
		case name == membershipFile && slices.Contains(membershipUnix, s):
			membership = true
		case name == askerFile && slices.Contains(askerUnix, s):
		case !slices.Contains(allowedUnix, s):
			bad("%s uses unix.%s: only the audited receive-side calls, and the membership's in %s, are allowed", name, s, membershipFile)
		}
	}
	for _, s := range selectors(af, "net") {
		if s != "InterfaceByName" {
			bad("%s uses net.%s: only net.InterfaceByName (a lookup) is allowed", name, s)
		}
	}
	for _, s := range selectors(af, "os") {
		if s == "NewFile" {
			bad("%s uses os.NewFile: a descriptor must not become a writable file", name)
		}
	}
	// The sends, in the query socket's file: one unix.Sendto per row of askTable, word for word, each row once:
	// unix.Sendto(fd, <the row's message>, 0, &unix.SockaddrInet4{Port: <port>, Addr: [4]byte{<group>}}); these selectors are the
	// only Sendto allowed anywhere (a method value, send := unix.Sendto, is another selector and is refused). The query socket
	// sets TTL 1 and no loopback, with literals.
	allowed := map[*ast.SelectorExpr]bool{}
	if name == askerFile {
		sent := map[string]int{}
		ast.Inspect(af, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok {
				return true
			}
			se, ok := call.Fun.(*ast.SelectorExpr)
			if !ok || !isIdent(se.X, "unix") {
				return true
			}
			switch se.Sel.Name {
			case "Sendto":
				row, ok := askRowOf(call)
				if !ok {
					bad("%s sends something that is not a row of the question table %v", name, askTable)
					break
				}
				sent[row]++
				allowed[se] = true
			case "SetsockoptInt":
				if len(call.Args) == 4 {
					if opt, ok := call.Args[2].(*ast.SelectorExpr); ok &&
						(opt.Sel.Name == "IP_MULTICAST_TTL" && isLit(call.Args[3], "1") || opt.Sel.Name == "IP_MULTICAST_LOOP" && isLit(call.Args[3], "0")) {
						allowed[opt] = true
					}
				}
			}
			return true
		})
		for row, n := range sent {
			if n > 1 {
				bad("%s sends %s %d times: one call per question", name, row, n)
			}
		}
		asker = len(sent) == len(askTable)
		if len(sent) > 0 && !asker {
			bad("%s sends %d of the %d questions of the table: update the table and the contract together", name, len(sent), len(askTable))
		}
	}
	setTTL, setLoop := false, false
	ast.Inspect(af, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.SelectorExpr:
			switch n.Sel.Name {
			case "Sendto", "Sendmsg", "SendmsgN", "Sendfile", "WriteTo", "WriteMsgUDP", "WriteToUDP", "Connect", "Listen":
				if !allowed[n] {
					bad("%s uses %s", name, n.Sel.Name)
				}
			case "IP_MULTICAST_TTL", "IP_MULTICAST_LOOP":
				if !allowed[n] {
					bad("%s sets %s other than to TTL 1 / no loopback with SetsockoptInt", name, n.Sel.Name)
				}
				setTTL = setTTL || n.Sel.Name == "IP_MULTICAST_TTL"
				setLoop = setLoop || n.Sel.Name == "IP_MULTICAST_LOOP"
			}
		case *ast.CallExpr:
			se, ok := n.Fun.(*ast.SelectorExpr)
			if !ok || se.Sel.Name != "Bind" {
				break
			}
			switch {
			case name == askerFile: // the query socket: the card's address, a port the kernel picks
				if len(n.Args) != 2 || !isInet4WithoutPort(n.Args[1]) {
					bad("%s binds the query socket to something other than an address with port 0", name)
				}
			case len(n.Args) != 2 || !isLinkLayer(n.Args[1]): // every other bind is the capture socket's link-layer bind
				bad("%s binds something that is not a link-layer address", name)
			}
		}
		if mutatesProtected(n) {
			bad("%s changes the discovery group or a question at run time", name)
		}
		return true
	})
	if name == askerFile && (!setTTL || !setLoop) {
		bad("%s does not set TTL 1 and no loopback on the query socket", name)
	}
	return problems, membership, asker
}

func isIdent(e ast.Expr, name string) bool { id, ok := e.(*ast.Ident); return ok && id.Name == name }

func isLit(e ast.Expr, v string) bool { l, ok := e.(*ast.BasicLit); return ok && l.Value == v }

// isByteConversionOf reports whether e is []byte(name).
func isByteConversionOf(e ast.Expr, name string) bool {
	c, ok := e.(*ast.CallExpr)
	if !ok || len(c.Args) != 1 || !isIdent(c.Args[0], name) {
		return false
	}
	at, ok := c.Fun.(*ast.ArrayType)
	return ok && at.Len == nil && isIdent(at.Elt, "byte")
}

// askRow is one discovery question: the constant sent, whether it is sent as a Probe (stamp(constant, id): the constant with only
// its eight-character ID slot replaced by hex digits, TestQuestionBytes) or as is ([]byte(constant)), and its destination.
type askRow struct {
	probe bool
	port  string
	addr  [4]string
}

// askTable is every datagram the module may send (INV-1): the SSDP search, the three WS-Discovery Probes and the SADP inquiry to the
// discovery group, the mDNS question to the mDNS group. Nothing else, to nowhere else: no broadcast, no device.
var askTable = map[string]askRow{
	"searchMessage":      {false, "1900", [4]string{"239", "255", "255", "250"}},
	"probeMessage":       {true, "3702", [4]string{"239", "255", "255", "250"}},
	"probeDeviceMessage": {true, "3702", [4]string{"239", "255", "255", "250"}},
	"probeONVIFMessage":  {true, "3702", [4]string{"239", "255", "255", "250"}},
	"mdnsMessage":        {false, "5353", [4]string{"224", "0", "0", "251"}},
	"sadpMessage":        {true, "37020", [4]string{"239", "255", "255", "250"}},
}

// askRowOf names the row of askTable a unix.Sendto call sends, word for word: unix.Sendto(fd, msg, 0, &unix.SockaddrInet4{Port:
// p, Addr: [4]byte{a, b, c, d}}) with msg []byte(constant) or stamp(constant, id) as the row says, and the row's port and address.
func askRowOf(call *ast.CallExpr) (string, bool) {
	if len(call.Args) != 4 || !isLit(call.Args[2], "0") {
		return "", false
	}
	name, probe := "", false
	if m, ok := call.Args[1].(*ast.CallExpr); ok && isIdent(m.Fun, "stamp") && len(m.Args) == 2 {
		id, ok1 := m.Args[0].(*ast.Ident)
		_, ok2 := m.Args[1].(*ast.Ident)
		if !ok1 || !ok2 {
			return "", false
		}
		name, probe = id.Name, true
	} else {
		for c := range askTable {
			if isByteConversionOf(call.Args[1], c) {
				name = c
			}
		}
	}
	row, ok := askTable[name]
	if !ok || row.probe != probe || !isAddress(call.Args[3], row.port, row.addr) {
		return "", false
	}
	return name, true
}

// isAddress reports whether e is &unix.SockaddrInet4{Port: port, Addr: [4]byte{addr...}}, nothing more.
func isAddress(e ast.Expr, port string, addr [4]string) bool {
	u, ok := e.(*ast.UnaryExpr)
	if !ok || u.Op != token.AND {
		return false
	}
	cl, ok := u.X.(*ast.CompositeLit)
	if !ok || len(cl.Elts) != 2 {
		return false
	}
	if se, ok := cl.Type.(*ast.SelectorExpr); !ok || se.Sel.Name != "SockaddrInet4" || !isIdent(se.X, "unix") {
		return false
	}
	portOK, addrOK := false, false
	for _, el := range cl.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			return false
		}
		switch {
		case isIdent(kv.Key, "Port"):
			portOK = isLit(kv.Value, port)
		case isIdent(kv.Key, "Addr"):
			a, ok := kv.Value.(*ast.CompositeLit)
			if !ok || len(a.Elts) != 4 {
				return false
			}
			addrOK = true
			for i, want := range addr {
				addrOK = addrOK && isLit(a.Elts[i], want)
			}
		}
	}
	return portOK && addrOK
}

// protected are the names a run-time change of which would change what the module sends or joins.
var protected = []string{"discoveryGroup", "searchMessage", "probeMessage", "probeDeviceMessage", "probeONVIFMessage", "mdnsMessage",
	"sadpMessage", "probeIDSlot", "sadpIDSlot", "probeHead", "probeAddr", "stamp"}

// mutatesProtected reports whether n assigns to, increments, takes the address of, or copies into a value rooted at a protected
// name (discoveryGroup[0] = 10, discoveryGroup := ..., &discoveryGroup, copy(discoveryGroup[:], ...)).
func mutatesProtected(n ast.Node) bool {
	var targets []ast.Expr
	switch n := n.(type) {
	case *ast.AssignStmt:
		targets = n.Lhs
	case *ast.IncDecStmt:
		targets = []ast.Expr{n.X}
	case *ast.UnaryExpr:
		if n.Op == token.AND {
			targets = []ast.Expr{n.X}
		}
	case *ast.CallExpr:
		if (isIdent(n.Fun, "copy") || isIdent(n.Fun, "append")) && len(n.Args) > 0 {
			targets = []ast.Expr{n.Args[0]}
		}
	}
	for _, t := range targets {
		if slices.Contains(protected, rootName(t)) {
			return true
		}
	}
	return false
}

// rootName is the identifier an expression's value is rooted at (x of x.f[i]), "" when there is none.
func rootName(e ast.Expr) string {
	for {
		switch x := e.(type) {
		case *ast.Ident:
			return x.Name
		case *ast.SelectorExpr:
			e = x.X
		case *ast.IndexExpr:
			e = x.X
		case *ast.SliceExpr:
			e = x.X
		case *ast.StarExpr:
			e = x.X
		case *ast.ParenExpr:
			e = x.X
		default:
			return ""
		}
	}
}

// isInet4WithoutPort reports whether e is &unix.SockaddrInet4{...} with no Port, or Port: 0.
func isInet4WithoutPort(e ast.Expr) bool {
	u, ok := e.(*ast.UnaryExpr)
	if !ok || u.Op != token.AND {
		return false
	}
	cl, ok := u.X.(*ast.CompositeLit)
	if !ok {
		return false
	}
	if se, ok := cl.Type.(*ast.SelectorExpr); !ok || se.Sel.Name != "SockaddrInet4" {
		return false
	}
	for _, el := range cl.Elts {
		kv, ok := el.(*ast.KeyValueExpr)
		if !ok {
			return false
		}
		if isIdent(kv.Key, "Port") {
			if lit, ok := kv.Value.(*ast.BasicLit); !ok || lit.Value != "0" {
				return false
			}
		}
	}
	return true
}

// The sends of the module are the constant questions of askTable, each to the group address and port written in its call, once,
// from a port the kernel picks, one hop, no loopback; nothing changes the group or a question at run time.
func TestContract_INV1_OnlyTheQuestionIsSent(t *testing.T) {
	t.Parallel()
	const head = "package capture\nimport \"golang.org/x/sys/unix\"\n"
	const opts = "func o(fd int) { _ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 1); _ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_LOOP, 0) }\n"
	const (
		ssdpTo = "&unix.SockaddrInet4{Port: 1900, Addr: [4]byte{239, 255, 255, 250}}"
		wsdTo  = "&unix.SockaddrInet4{Port: 3702, Addr: [4]byte{239, 255, 255, 250}}"
		mdnsTo = "&unix.SockaddrInet4{Port: 5353, Addr: [4]byte{224, 0, 0, 251}}"
		sadpTo = "&unix.SockaddrInet4{Port: 37020, Addr: [4]byte{239, 255, 255, 250}}"
	)
	send := func(fn, msg, to string) string {
		return "func " + fn + "(fd int, id [4]byte) error { return unix.Sendto(fd, " + msg + ", 0, " + to + ") }\n"
	}
	ssdp := send("s1", "[]byte(searchMessage)", ssdpTo)
	wsd := send("s2", "stamp(probeMessage, id)", wsdTo)
	dev := send("s3", "stamp(probeDeviceMessage, id)", wsdTo)
	onvif := send("s4", "stamp(probeONVIFMessage, id)", wsdTo)
	mdns := send("s5", "[]byte(mdnsMessage)", mdnsTo)
	sadp := send("s7", "stamp(sadpMessage, id)", sadpTo)
	good := ssdp + wsd + dev + onvif + mdns + sadp
	others := wsd + dev + onvif + mdns + sadp  // every row but the SSDP one
	notSADP := ssdp + wsd + dev + onvif + mdns // every row but the SADP one
	run := filepath.Join("capture", "run.go")
	for name, c := range map[string]struct{ file, src string }{
		"another message":                     {askerFile, head + opts + others + send("s1", `[]byte("x")`, ssdpTo)},
		"another address":                     {askerFile, head + opts + others + send("s1", "[]byte(searchMessage)", "&unix.SockaddrInet4{Port: 1900, Addr: [4]byte{10, 0, 0, 1}}")},
		"another port":                        {askerFile, head + opts + others + send("s1", "[]byte(searchMessage)", "&unix.SockaddrInet4{Port: 22, Addr: [4]byte{239, 255, 255, 250}}")},
		"a Probe to the SSDP port":            {askerFile, head + opts + ssdp + send("s2", "stamp(probeMessage, id)", ssdpTo) + dev + onvif + mdns},
		"a Probe to the mDNS group":           {askerFile, head + opts + ssdp + send("s2", "stamp(probeMessage, id)", "&unix.SockaddrInet4{Port: 3702, Addr: [4]byte{224, 0, 0, 251}}") + dev + onvif + mdns},
		"mDNS to the discovery group":         {askerFile, head + opts + ssdp + wsd + dev + onvif + send("s5", "[]byte(mdnsMessage)", "&unix.SockaddrInet4{Port: 5353, Addr: [4]byte{239, 255, 255, 250}}")},
		"mDNS to a device":                    {askerFile, head + opts + ssdp + wsd + dev + onvif + send("s5", "[]byte(mdnsMessage)", "&unix.SockaddrInet4{Port: 5353, Addr: [4]byte{192, 168, 1, 20}}")},
		"a swapped constant":                  {askerFile, head + opts + ssdp + wsd + dev + onvif + send("s5", "[]byte(searchMessage)", mdnsTo)},
		"a Probe without its ID":              {askerFile, head + opts + ssdp + send("s2", "[]byte(probeMessage)", wsdTo) + dev + onvif + mdns},
		"stamp on a message that is no Probe": {askerFile, head + opts + ssdp + wsd + dev + onvif + send("s5", "stamp(mdnsMessage, id)", mdnsTo)},
		"an ID that is computed":              {askerFile, head + opts + ssdp + send("s2", "stamp(probeMessage, f(id))", wsdTo) + dev + onvif + mdns},
		"a Probe of another text":             {askerFile, head + opts + ssdp + send("s2", `stamp("<x/>", id)`, wsdTo) + dev + onvif + mdns},
		"an address in a variable":            {askerFile, head + opts + others + "var to = " + ssdpTo + "\nfunc s1(fd int) error { return unix.Sendto(fd, []byte(searchMessage), 0, to) }\n"},
		"two sends of one question":           {askerFile, head + opts + good + send("s6", "[]byte(searchMessage)", ssdpTo)},
		"a question missing":                  {askerFile, head + opts + ssdp + wsd + dev + onvif},
		"the inquiry missing":                 {askerFile, head + opts + notSADP},
		"the inquiry by broadcast":            {askerFile, head + opts + notSADP + send("s7", "stamp(sadpMessage, id)", "&unix.SockaddrInet4{Port: 37020, Addr: [4]byte{255, 255, 255, 255}}")},
		"the inquiry to a subnet broadcast":   {askerFile, head + opts + notSADP + send("s7", "stamp(sadpMessage, id)", "&unix.SockaddrInet4{Port: 37020, Addr: [4]byte{192, 168, 1, 255}}")},
		"the inquiry to a device":             {askerFile, head + opts + notSADP + send("s7", "stamp(sadpMessage, id)", "&unix.SockaddrInet4{Port: 37020, Addr: [4]byte{192, 168, 1, 64}}")},
		"the inquiry to another port":         {askerFile, head + opts + notSADP + send("s7", "stamp(sadpMessage, id)", "&unix.SockaddrInet4{Port: 10001, Addr: [4]byte{239, 255, 255, 250}}")},
		"the inquiry without its Uuid":        {askerFile, head + opts + notSADP + send("s7", "[]byte(sadpMessage)", sadpTo)},
		"a Ubiquiti question":                 {askerFile, head + opts + good + send("s8", `[]byte("\x01\x00\x00\x00")`, "&unix.SockaddrInet4{Port: 10001, Addr: [4]byte{255, 255, 255, 255}}")},
		"broadcast allowed on the socket":     {askerFile, head + opts + good + "func b(fd int) { _ = unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_BROADCAST, 1) }\n"},
		"a unicast hop limit":                 {askerFile, head + opts + good + "func b(fd int) { _ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_TTL, 1) }\n"},
		"the inquiry shadowed":                {askerFile, head + opts + good + "func z() { sadpMessage := \"x\"; _ = sadpMessage }\n"},
		"a method value":                      {askerFile, head + opts + good + "func m(fd int) { send := unix.Sendto; _ = send(fd, []byte(\"x\"), 0, &unix.SockaddrInet4{Port: 22, Addr: [4]byte{10, 0, 0, 1}}) }\n"},
		"a fixed own port":                    {askerFile, head + opts + good + "func b(fd int) error { return unix.Bind(fd, &unix.SockaddrInet4{Port: 1900}) }\n"},
		"a fixed own port 5353":               {askerFile, head + opts + good + "func b(fd int) error { return unix.Bind(fd, &unix.SockaddrInet4{Port: 5353}) }\n"},
		"TTL 255":                             {askerFile, head + good + "func o(fd int) { _ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 255); _ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_LOOP, 0) }\n"},
		"loopback on":                         {askerFile, head + good + "func o(fd int) { _ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_TTL, 1); _ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_LOOP, 1) }\n"},
		"TTL not set":                         {askerFile, head + good + "func o(fd int) { _ = unix.SetsockoptInt(fd, unix.IPPROTO_IP, unix.IP_MULTICAST_LOOP, 0) }\n"},
		"a send elsewhere":                    {run, head + ssdp},
		"stamp shadowed":                      {askerFile, head + opts + good + "func z() { stamp := func(string, [4]byte) []byte { return nil }; _ = stamp }\n"},
		"a question shadowed":                 {askerFile, head + opts + good + "func z() { mdnsMessage := \"x\"; _ = mdnsMessage }\n"},
		"the group changed":                   {run, "package capture\nfunc g() { discoveryGroup[0] = 10 }\n"},
		"the group shadowed":                  {run, "package capture\nfunc g() { discoveryGroup := [4]byte{10, 0, 0, 1}; _ = discoveryGroup }\n"},
		"the group's address":                 {run, "package capture\nfunc g() *[4]byte { return &discoveryGroup }\n"},
		"the group copied into":               {run, "package capture\nfunc g() { copy(discoveryGroup[:], []byte{10, 0, 0, 1}) }\n"},
	} {
		af, err := parser.ParseFile(token.NewFileSet(), "x.go", c.src, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if problems, _, _ := transmitProblems(c.file, af); len(problems) == 0 {
			t.Errorf("%s: not caught", name)
		}
	}
	// the shape the rules allow passes
	af, err := parser.ParseFile(token.NewFileSet(), "x.go", head+opts+good+"func b(fd int, a [4]byte) error { return unix.Bind(fd, &unix.SockaddrInet4{Addr: a}) }\n", 0)
	if err != nil {
		t.Fatal(err)
	}
	if problems, _, asker := transmitProblems(askerFile, af); len(problems) != 0 || !asker {
		t.Errorf("the allowed shape: %v (asker %v)", problems, asker)
	}
}

// The checks of INV-1 cannot be dodged by importing a guarded package under another name or with a dot.
func TestContract_INV1_RenamedImportsAreCaught(t *testing.T) {
	t.Parallel()
	for name, src := range map[string]string{
		"renamed unix":    "package capture\nimport u \"golang.org/x/sys/unix\"\nfunc f(fd int) { _, _ = u.Write(fd, nil) }\n",
		"renamed net":     "package capture\nimport n \"net\"\nfunc f() { c, _ := n.ListenUDP(\"udp\", nil); _ = c }\n",
		"dot net":         "package capture\nimport . \"net\"\nfunc f() { c, _ := DialUDP(\"udp\", nil, nil); _, _ = c.Write(nil) }\n",
		"renamed syscall": "package capture\nimport s \"syscall\"\nfunc f(fd int) { _, _ = s.Write(fd, nil) }\n",
		"x/net":           "package capture\nimport \"golang.org/x/net/icmp\"\nvar _ icmp.Message\n",
	} {
		af, err := parser.ParseFile(token.NewFileSet(), "x.go", src, 0)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if problems, _, _ := transmitProblems(filepath.Join("capture", "x.go"), af); len(problems) == 0 {
			t.Errorf("%s: not caught", name)
		}
	}
}

// isLinkLayer reports whether e is &syscall.SockaddrLinklayer{...}.
func isLinkLayer(e ast.Expr) bool {
	u, ok := e.(*ast.UnaryExpr)
	if !ok || u.Op != token.AND {
		return false
	}
	cl, ok := u.X.(*ast.CompositeLit)
	if !ok {
		return false
	}
	se, ok := cl.Type.(*ast.SelectorExpr)
	return ok && se.Sel.Name == "SockaddrLinklayer"
}

// INV-1: with a SPAN card, the membership and the discovery capture are on the box's other card and never on the SPAN card; the
// box's own LAN announcements reach inventory beside the SPAN metadata; module off ends the membership. Through Service.Run and,
// in the remote run, through the link.
func TestContract_INV1_NeverOnTheSpanCard(t *testing.T) {
	t.Parallel()
	g := &groupRec{}
	lan := &openSource{files: map[string][]pktgen.Frame{"eth0": pktgen.LANDiscovery(), "eth1": pktgen.SpanMetadata()}, hold: true}
	e := newEnv(t, map[string][]pktgen.Frame{"eth1": pktgen.SpanMetadata()}, true, func(c *sp.Config, _ *env) {
		c.Join, c.OpenLAN, c.OpenAsker = g.join, lan.open, g.openAsker
	})
	e.host.setFilters()
	e.setInterface("eth1", true)
	stop := e.run()
	waitFor(t, "the PC's name from the LAN card", func() bool {
		return e.obsCount(func(o inventory.ObservationRow) bool { return o.Value == "PC-ACCOUNTING-01" }) > 0
	})
	waitFor(t, "metadata from the SPAN card", func() bool { return len(e.meta.all()) > 0 })
	waitFor(t, "the membership on eth0", func() bool { return slices.Contains(g.cards(), "eth0") })
	stop()
	if g.held() != 0 {
		t.Errorf("%d memberships and query sockets held after the module stopped", g.held())
	}
	if !slices.Contains(g.cards(), "ask:eth0|"+pktgen.BoxIP.String()) {
		t.Errorf("no query socket on eth0 at the box's address: %v", g.cards())
	}
	for _, c := range g.cards() {
		c = strings.TrimPrefix(c, "ask:")
		c, _, _ = strings.Cut(c, "|")
		if c != "eth0" {
			t.Errorf("joined on %s", c)
		}
	}
	for _, c := range lan.opens() {
		if c != "eth0" {
			t.Errorf("the discovery capture opened %s", c)
		}
	}
	for _, c := range e.src.opens() {
		if c != "eth1" {
			t.Errorf("the SPAN capture opened %s", c)
		}
	}
	for _, it := range e.meta.all() {
		if it.Kind == capture.MetaDNS && it.Name == "example.org" { // the LAN recording's DNS query: the discovery card gives no metadata
			t.Errorf("metadata from the discovery card: %+v", it)
		}
	}
}

// groupRec is the membership of a test: it records the cards joined and how many memberships are held.
type groupRec struct {
	mu     sync.Mutex
	joined []string
	open   int
}

type recMember struct{ g *groupRec }

func (g *groupRec) join(card string) (capture.Membership, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.joined = append(g.joined, card)
	g.open++
	return recMember{g}, nil
}

func (m recMember) Renew() error { return nil }

func (g *groupRec) openAsker(card string, addr netip.Addr) (capture.Asker, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.joined = append(g.joined, "ask:"+card+"|"+addr.String())
	g.open++
	return recAsker{g}, nil
}

type recAsker struct{ g *groupRec }

func (recAsker) Port() uint16                                { return 50123 }
func (recAsker) Ask(capture.Question, capture.ProbeID) error { return nil }
func (a recAsker) Close() error                              { a.g.mu.Lock(); a.g.open--; a.g.mu.Unlock(); return nil }
func (m recMember) Close() error                             { m.g.mu.Lock(); m.g.open--; m.g.mu.Unlock(); return nil }

func (g *groupRec) cards() []string { g.mu.Lock(); defer g.mu.Unlock(); return slices.Clone(g.joined) }
func (g *groupRec) held() int       { g.mu.Lock(); defer g.mu.Unlock(); return g.open }

// INV-2: only CAP_NET_RAW, no listening port; the one effect on the LAN, the discovery membership, is declared.
func TestContract_INV2_OnlyNetRawNoListener(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	raw, err := os.ReadFile("MANIFEST.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var m struct {
		Permissions []string `yaml:"permissions"`
		Ports       []any    `yaml:"ports"`
	}
	if err := yaml.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	slices.Sort(m.Permissions)
	if !slices.Equal(m.Permissions, []string{"net_raw", "outbound:lan-multicast", "pcap"}) || len(m.Ports) != 0 {
		t.Errorf("manifest permissions %v ports %v: want [net_raw outbound:lan-multicast pcap] and none", m.Permissions, m.Ports)
	}
}

// INV-3: the only fields that leave a packet are the allowed ones, and the secrets of the HTTP fixture
// do not survive into the metadata, the observations, the database or the audit log.
func TestContract_INV3_NoPayloadStored(t *testing.T) {
	t.Parallel()
	var fields []string
	for f := range reflect.TypeFor[capture.MetaItem]().Fields() {
		fields = append(fields, f.Name)
	}
	allowed := []string{"Kind", "At", "SrcMAC", "SrcIP", "DstIP", "Name", "QType", "Proto", "SrcPort", "DstPort", "Packets", "Bytes", "First"}
	if !slices.Equal(fields, allowed) {
		t.Fatalf("MetaItem fields %v, want %v: a new field is a new thing stored about traffic; change CONTRACT INV-3 first", fields, allowed)
	}
	for f := range reflect.TypeFor[capture.MetaItem]().Fields() {
		if k := f.Type.Kind(); k == reflect.Slice || k == reflect.Map || k == reflect.Interface || k == reflect.Pointer {
			t.Errorf("MetaItem.%s is a %s: it could carry bytes of a packet", f.Name, k)
		}
	}
	e := newEnv(t, map[string][]pktgen.Frame{"eth1": pktgen.SpanMetadata()}, false)
	e.host.setFilters()
	e.setInterface("eth1", true)
	stop := e.run()
	want := []capture.MetaKind{capture.MetaDNS, capture.MetaSNI, capture.MetaHTTP, capture.MetaFlow}
	kindsOf := func(items []capture.MetaItem) map[capture.MetaKind]bool {
		k := map[capture.MetaKind]bool{}
		for _, it := range items {
			k[it.Kind] = true
		}
		return k
	}
	// Wait for every kind, not for the first item: a slow machine delivers the recording in several flushes.
	waitFor(t, "metadata of every kind", func() bool {
		k := kindsOf(e.meta.all())
		return e.sink.count() > 0 && k[capture.MetaDNS] && k[capture.MetaSNI] && k[capture.MetaHTTP] && k[capture.MetaFlow]
	})
	stop()
	items := e.meta.all()
	kinds := kindsOf(items)
	for _, k := range want {
		if !kinds[k] {
			t.Errorf("no %s item in %d items", k, len(items))
		}
	}
	saysRows, _ := e.says.rows() // the header reader's results (INV-13): a family token, never the request
	dump := fmt.Sprintf("%+v %+v %+v", items, e.sink.got, saysRows)
	dump += fmt.Sprintf("%+v %+v", e.devices(), e.observations())
	for _, tbl := range []string{"core_audit", "sp_sensor", "sp_span_stat", "sp_seq"} {
		rows, err := e.db.Reader().QueryContext(t.Context(), "SELECT * FROM "+tbl)
		if err != nil {
			t.Fatal(err)
		}
		cols, _ := rows.Columns()
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		for rows.Next() {
			if err := rows.Scan(ptrs...); err != nil {
				t.Fatal(err)
			}
			dump += fmt.Sprint(vals...)
		}
		_ = rows.Close()
	}
	for _, secret := range []string{"SECRET", "hunter2", "Bearer", "Cookie", "/login"} {
		if strings.Contains(dump, secret) {
			t.Errorf("%q reached storage or a sink", secret)
		}
	}
	// the tables of the module hold no column that could carry content
	for _, c := range columns(t, e, "sp_sensor", "sp_span_stat", "sp_seq") {
		if !slices.Contains([]string{"id", "name", "interface", "span", "version", "last_seen", "devices_seen", "sensor_id", "packets_per_s", "other_macs", "last_packet_at", "measured_at", "epoch", "last_seq"}, c) {
			t.Errorf("unexpected column %s", c)
		}
	}
}

func columns(t *testing.T, e *env, tables ...string) []string {
	t.Helper()
	var out []string
	for _, tbl := range tables {
		rows, err := e.db.Reader().QueryContext(t.Context(), "SELECT name FROM pragma_table_info('"+tbl+"')")
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var n string
			if err := rows.Scan(&n); err != nil {
				t.Fatal(err)
			}
			out = append(out, n)
		}
		_ = rows.Close()
	}
	return out
}

// INV-4: there is a fuzz target for every parser, malformed input is counted and the loop carries on.
func TestContract_INV4_ParsersAreFuzzedAndFailClosed(t *testing.T) {
	t.Parallel()
	src, err := os.ReadFile("capture/fuzz_test.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"FuzzParseARP", "FuzzParseDHCP", "FuzzParseDNS", "FuzzParseSSDP", "FuzzParseLLDP", "FuzzParseClientHelloSNI", "FuzzParseHTTPHost", "FuzzFileSource", "FuzzEngineHandle",
		"FuzzParseSADP", "FuzzParseUbiquiti"} {
		if !strings.Contains(string(src), "func "+name+"(") {
			t.Errorf("no fuzz target %s", name)
		}
	}
	e := newEnv(t, map[string][]pktgen.Frame{"eth1": pktgen.Malformed()}, false)
	e.setInterface("eth1", true)
	stop := e.run()
	// a broken SSDP body keeps a sound IP header: its source's address claim (self_ip) is kept, as its flow is counted. The good packet's
	// one attribute is its source's MAC row; the malformed frames give none. The check is on the set of distinct attributes: a slow
	// store makes the sensor deliver a batch again and the counting sink keeps both copies, which is a retry, not a second attribute.
	want := "mac=" + pktgen.PC.String()
	waitFor(t, "the good packet after the bad ones", func() bool { return slices.Contains(e.sink.attributeFields(), want) })
	stop()
	got := e.sink.attributeFields()
	slices.Sort(got)
	if got = slices.Compact(got); !slices.Equal(got, []string{want}) {
		t.Errorf("attributes from the malformed set: %v, want only %s", got, want)
	}
}

// INV-5: every observation is source passive with a confidence in [0,1], goes through observe.Sink, and the
// module never touches inv_* itself.
func TestContract_INV5_ObservationsArePassiveThroughTheSink(t *testing.T) {
	t.Parallel()
	e := newEnv(t, frames(), false)
	e.setInterface("eth0", false)
	stop := e.run()
	waitFor(t, "observations", func() bool {
		return e.obsCount(func(o inventory.ObservationRow) bool { return o.Source == "passive" }) >= 10
	})
	stop()
	for _, o := range e.sink.got {
		if o.Source != observe.Passive || o.Confidence <= 0 || o.Confidence > 1 || !observe.ValidField(o.Field) {
			t.Errorf("bad observation %+v", o)
		}
	}
	if n := e.obsCount(func(o inventory.ObservationRow) bool { return o.Source != "passive" }); n != 0 {
		t.Errorf("%d observations with another source", n)
	}
	if e.obsCount(func(o inventory.ObservationRow) bool { return o.Source == "passive" }) == 0 {
		t.Error("the inventory recorded nothing")
	}
	for name, af := range sources(t) {
		ast.Inspect(af, func(n ast.Node) bool {
			if bl, ok := n.(*ast.BasicLit); ok && bl.Kind == token.STRING && strings.Contains(bl.Value, "inv_") {
				t.Errorf("%s mentions %s: the module must not touch inv_* (FORBID-3)", name, bl.Value)
			}
			return true
		})
	}
}

// INV-6: a new MAC becomes an unapproved device; the box itself never becomes a device.
func TestContract_INV6_NewMACUnapprovedBoxIsNotADevice(t *testing.T) {
	t.Parallel()
	e := newEnv(t, frames(), false)
	e.setInterface("eth0", false)
	stop := e.run()
	want := []pktgen.MAC{pktgen.PC, pktgen.Printer, pktgen.Router, pktgen.Switch}
	// Wait for every device, not the first one: a slow machine delivers the recording in several flushes.
	waitFor(t, "every device", func() bool {
		for _, m := range want {
			if e.device(m.String()) == nil {
				return false
			}
		}
		return true
	})
	stop()
	for _, m := range want {
		if d := e.device(m.String()); d == nil || d.Approved || d.Origin != "discovered" {
			t.Errorf("device %s: %+v, want one unapproved discovered device", m, d)
		}
	}
	for _, d := range e.devices() {
		if (d.MAC != nil && *d.MAC == pktgen.Box.String()) || d.IP == pktgen.BoxIP.String() {
			t.Errorf("the box became a device: %+v", d)
		}
	}
	// a name pointed at a device that is not the sender is not stored for it
	if n := e.obsCount(func(o inventory.ObservationRow) bool { return strings.Contains(o.Value, "liar") }); n != 0 {
		t.Errorf("%d observations from a spoofed mDNS name", n)
	}
}

// INV-7: excluded traffic leaves no row at all, not even a device or a stat of its own.
func TestContract_INV7_ExclusionBeforeExtraction(t *testing.T) {
	t.Parallel()
	e := newEnv(t, map[string][]pktgen.Frame{"eth1": pktgen.SpanMetadata()}, false)
	e.host.setFilters(sensorlink.Filter{Type: "cidr", Value: pktgen.PhoneIP.String() + "/32"}, sensorlink.Filter{Type: "host", Value: pktgen.PCIP.String()})
	e.setInterface("eth1", true)
	stop := e.run()
	waitFor(t, "the printer's ARP", func() bool { return e.sink.count() > 0 })
	stop()
	for _, it := range e.meta.all() {
		if it.SrcIP == pktgen.PhoneIP || it.SrcIP == pktgen.PCIP || it.DstIP == pktgen.PCIP || it.DstIP == pktgen.PhoneIP {
			t.Errorf("excluded traffic left an item: %+v", it)
		}
	}
	for _, o := range e.sink.got {
		if o.AssetHint.MAC == pktgen.Phone.String() || o.AssetHint.MAC == pktgen.PC.String() {
			t.Errorf("excluded device observed: %+v", o)
		}
	}
	for _, d := range e.devices() {
		if (d.MAC != nil && (*d.MAC == pktgen.Phone.String() || *d.MAC == pktgen.PC.String())) || d.IP == pktgen.PhoneIP.String() || d.IP == pktgen.PCIP.String() {
			t.Errorf("an excluded device is in the inventory: %+v", d)
		}
	}
	// an unreadable filter stops the capture instead of being ignored
	bad := newEnv(t, map[string][]pktgen.Frame{"eth1": pktgen.SpanMetadata()}, false)
	bad.host.setFilters(sensorlink.Filter{Type: "port", Value: "nope"})
	bad.setInterface("eth1", true)
	stopBad := bad.run()
	pause(t, 100*time.Millisecond)
	stopBad()
	if bad.sink.count() != 0 || len(bad.meta.all()) != 0 {
		t.Error("capture ran with a filter that could not be read")
	}
}

// INV-8: the sensor only calls out, and a batch is applied once per (epoch, seq).
func TestContract_INV8_OutboundOnlyIdempotentBySeq(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	checkNeverTransmits(t) // no listener and no sender: the package cannot be called into
	e := newEnv(t, nil, false)
	ctx := t.Context()
	batch := func(seq int64, value string) *sensorlink.ObservationsRequest {
		return &sensorlink.ObservationsRequest{Epoch: strings.Repeat("a", 32), Seq: seq, Items: []sensorlink.ObservationItem{
			{MAC: "aa:bb:cc:00:00:99", Field: "hostname", Value: value, Confidence: 0.6, SeenAt: pktgen.T0}}}
	}
	rep, err := e.svc.Observations(ctx, batch(1, "x"))
	if err != nil || rep.AckSeq != 1 || len(rep.Rejected) != 0 {
		t.Fatalf("first submit: %+v %v", rep, err)
	}
	if rep, err := e.svc.Observations(ctx, batch(1, "x")); err != nil || rep.AckSeq != 1 || len(rep.Rejected) != 0 {
		t.Fatalf("replayed seq: %+v %v", rep, err)
	}
	if n := e.obsCount(func(o inventory.ObservationRow) bool { return o.Value == "x" && o.Source == "passive" }); n != 1 {
		t.Fatalf("%d observations after a replay, want 1", n)
	}
}

// INV-9: interface must be one of the box's, a SPAN card has no IP, the change is audited with the update;
// a SPAN port that only carries the box's own frames is reported as own_only.
func TestContract_INV9_InterfaceRulesAndOwnOnlyWarning(t *testing.T) {
	t.Parallel()
	e := newEnv(t, map[string][]pktgen.Frame{"eth1": pktgen.SpanOwnOnly()}, true, withClock(pktgen.T0.Add(5*time.Second)))
	ctx := t.Context()
	for name, c := range map[string]struct {
		iface string
		span  bool
	}{"unknown card": {"eth9", false}, "SPAN on a card with an IP": {"eth0", true}, "SPAN without a card": {"", true}} {
		err := e.svc.SetInterface(ctx, "admin@example.org", sp.SensorID, c.iface, c.span)
		if !errors.Is(err, sp.ErrBadInterface) {
			t.Errorf("%s: got %v, want ErrBadInterface", name, err)
		}
	}
	if err := e.svc.SetInterface(ctx, "admin@example.org", "sn-other", "eth1", true); !errors.Is(err, sp.ErrNotFound) {
		t.Errorf("unknown sensor: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'sensor.interface_set'`); n != 0 {
		t.Errorf("%d audit rows for refused changes", n)
	}
	e.setInterface("eth1", true)
	var user, detail string
	if err := e.db.Reader().QueryRowContext(ctx, `SELECT user, detail FROM core_audit WHERE action = 'sensor.interface_set'`).Scan(&user, &detail); err != nil || user != "admin@example.org" || !strings.Contains(detail, "eth1") {
		t.Fatalf("audit row: %q %q %v", user, detail, err)
	}
	list, err := e.svc.Status(ctx)
	if err != nil || len(list) != 1 || list[0].Interface == nil || *list[0].Interface != "eth1" || !list[0].Span || !slices.Equal(list[0].Interfaces, []string{"eth0", "eth1"}) {
		t.Fatalf("status %+v %v", list, err)
	}
	e.run()
	waitFor(t, "own_only", func() bool {
		st, err := e.svc.SpanStats(ctx)
		return err == nil && st.Verdict == sp.VerdictOwnOnly
	})
	e.host.setLink("eth1", false) // the sensor says so in its next heartbeat
	waitFor(t, "no_link", func() bool {
		st, _ := e.svc.SpanStats(ctx)
		return st.Verdict == sp.VerdictNoLink
	})
}

// INV-10: Fingerbank is not part of this module yet; nothing in it can reach out.
func TestContract_INV10_FingerbankAbsent(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	for name, af := range sources(t) {
		ast.Inspect(af, func(n ast.Node) bool {
			if id, ok := n.(*ast.Ident); ok && strings.Contains(strings.ToLower(id.Name), "fingerbank") {
				t.Errorf("%s has %s: Fingerbank needs its own work package, a BYOK key and a PRIVACY.md row first", name, id.Name)
			}
			return true
		})
	}
}

// POST-1: while capturing, the sensor is online and last_seen moves.
func TestContract_POST1_OnlineWhileCapturing(t *testing.T) {
	t.Parallel()
	e := newEnv(t, frames(), true)
	if list, _ := e.svc.Status(t.Context()); list[0].Status != "never_connected" || list[0].LastSeen != nil || len(list[0].Interfaces) != 0 {
		t.Fatalf("before the sensor said anything: %+v", list[0])
	}
	e.setInterface("eth0", false)
	e.run()
	waitFor(t, "online", func() bool {
		list, err := e.svc.Status(t.Context())
		return err == nil && list[0].Status == "online" && list[0].LastSeen != nil && list[0].DevicesSeen > 0
	})
	if got := e.src.opens(); !slices.Equal(got, []string{"eth0"}) {
		t.Errorf("opened %v", got)
	}
}

// POST-2: SetInterface moves the capture to the new card in the same request, and audits it.
func TestContract_POST2_CaptureMovesToTheNewCard(t *testing.T) {
	t.Parallel()
	e := newEnv(t, frames(), true)
	e.setInterface("eth0", false)
	e.run()
	waitFor(t, "first card", func() bool { return len(e.src.opens()) == 1 })
	e.setInterface("eth1", true)
	waitFor(t, "second card", func() bool { return slices.Equal(e.src.opens(), []string{"eth0", "eth1"}) })
	waitFor(t, "the first source closed", func() bool { return e.src.closes() >= 1 })
	if n := e.count(`SELECT count(*) FROM core_audit WHERE action = 'sensor.interface_set'`); n != 2 {
		t.Errorf("%d audit rows, want 2", n)
	}
	waitFor(t, "SPAN metadata after the move", func() bool { return len(e.meta.all()) > 0 })
}

// POST-3: the same seq twice creates no second observation; a lower one neither; a new epoch starts over.
func TestContract_POST3_SameSeqNoSecondObservation(t *testing.T) {
	t.Parallel()
	backendOnly(t)
	e := newEnv(t, nil, false)
	epoch := strings.Repeat("b", 32)
	req := func(epoch string, seq int64, v string) *sensorlink.ObservationsRequest {
		return &sensorlink.ObservationsRequest{Epoch: epoch, Seq: seq, Items: []sensorlink.ObservationItem{
			{MAC: "aa:bb:cc:00:00:98", Field: "hostname", Value: v, Confidence: 0.6, SeenAt: pktgen.T0}}}
	}
	ctx := t.Context()
	for _, c := range []struct {
		seq int64
		val string
	}{{5, "one"}, {5, "two"}, {4, "three"}, {6, "four"}} {
		rep, err := e.svc.Observations(ctx, req(epoch, c.seq, c.val))
		if err != nil || rep.AckSeq != c.seq {
			t.Errorf("seq %d: %+v %v", c.seq, rep, err)
		}
	}
	hostnames := func() int {
		return e.obsCount(func(o inventory.ObservationRow) bool { return o.Source == "passive" && o.Field == "hostname" })
	}
	if n := hostnames(); n != 2 {
		t.Errorf("%d hostname observations, want 2 (one, four)", n)
	}
	if e.count(`SELECT last_seq FROM sp_seq WHERE epoch = '`+epoch+`'`) != 6 {
		t.Error("last_seq of the epoch is not 6")
	}
	if _, err := e.svc.Observations(ctx, req(epoch, 1, "after a restart")); err != nil { // an old seq of a known epoch
		t.Fatal(err)
	}
	if _, err := e.svc.Observations(ctx, req(strings.Repeat("c", 32), 1, "new epoch")); err != nil { // the sensor restarted: seq 1 of a new epoch counts
		t.Fatal(err)
	}
	if n := hostnames(); n != 3 {
		t.Errorf("%d hostname observations after a new epoch, want 3", n)
	}
	var e1 *sensorlink.Error
	if _, err := e.svc.Observations(ctx, req(epoch, 0, "x")); !errors.As(err, &e1) || e1.Code != sensorlink.CodeInvalidRequest {
		t.Errorf("seq 0: %v", err)
	}
	rep, err := e.svc.Observations(ctx, &sensorlink.ObservationsRequest{Epoch: strings.Repeat("d", 32), Seq: 1, Items: []sensorlink.ObservationItem{
		{MAC: "aa:bb:cc:00:00:97", Field: "ip", Value: "x", Confidence: 0.5, SeenAt: pktgen.T0}}})
	if err != nil || len(rep.Rejected) != 1 || rep.Rejected[0].Code != "invalid_item" {
		t.Errorf("an unknown field: %+v %v", rep, err)
	}
}

// POST-4: the SPAN stats are measured from the frames heard: a mirror with other devices is ok, with the
// box only it is own_only, a quiet one has no traffic, a stopped capture too.
func TestContract_POST4_SpanStatsAreMeasured(t *testing.T) {
	t.Parallel()
	e := newEnv(t, map[string][]pktgen.Frame{"eth1": pktgen.SpanMetadata()}, true, withClock(pktgen.T0.Add(13*time.Second)), withSinglePass())
	ctx := t.Context()
	if st, _ := e.svc.SpanStats(ctx); st.Verdict != sp.VerdictOff {
		t.Fatalf("no SPAN configured: %+v", st)
	}
	e.setInterface("eth1", true)
	if st, _ := e.svc.SpanStats(ctx); st.Verdict != sp.VerdictNoTraffic || st.PPS != 0 {
		t.Fatalf("configured but not listening: %+v", st)
	}
	e.run()
	var st sp.SpanStats
	waitFor(t, "measurement", func() bool {
		st, _ = e.svc.SpanStats(ctx)
		return st.Verdict == sp.VerdictOK && st.OtherMACs == 3 && st.LastPacket.Equal(pktgen.T0.Add(10*time.Second))
	})
	// the fixture has 13 frames in 10 s of the 13 s window, from PC, Router, Phone, Printer and the box; the printer's ARP is a broadcast, so others = PC, Router, Phone = 3
	if st.OtherMACs != 3 || st.PPS < 1 || !st.LastPacket.Equal(pktgen.T0.Add(10*time.Second)) {
		t.Errorf("stats %+v", st)
	}
	waitFor(t, "stats saved", func() bool {
		return e.count(`SELECT count(*) FROM sp_span_stat WHERE other_macs = 3 AND last_packet_at IS NOT NULL`) == 1
	})
	list, _ := e.svc.Status(ctx)
	if list[0].SpanStatus.Verdict != "ok" || list[0].SpanStatus.OtherMACs != 3 {
		t.Errorf("sensor card: %+v", list[0].SpanStatus)
	}
	e.setClock(func() time.Time { return pktgen.T0.Add(5 * time.Minute) }) // five quiet minutes later
	if st, _ := e.svc.SpanStats(ctx); st.Verdict != sp.VerdictNoTraffic || st.PPS != 0 {
		t.Errorf("silent mirror: %+v", st)
	}
}

// SYS-5: the capture runs only while the module is on and leaves no goroutine behind; nothing is written
// after it was turned off.
func TestContract_CaptureFollowsTheModuleSwitch(t *testing.T) {
	t.Parallel()
	e := newEnv(t, frames(), true)
	e.setInterface("eth0", false)
	gate := &switchGate{on: map[string]bool{}}
	sched := jobs.New(nopLog(), gate, nil)
	if err := sched.Add(jobs.Job{Module: "sensor-passive", Name: "capture", Every: 20 * time.Millisecond, Run: e.job()}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); sched.Run(ctx) }()
	pause(t, 60*time.Millisecond)
	if len(e.src.opens()) != 0 {
		t.Fatal("capture started while the module was off")
	}
	gate.set(true)
	sched.ModuleChanged("sensor-passive", true)
	waitFor(t, fmt.Sprintf("capture to start (opens %v sink %d)", e.src.opens(), e.sink.count()), func() bool { return len(e.src.opens()) == 1 && e.sink.count() > 0 })
	if remoteMode() { // the remote capture is told by core: a real 409 module_off, while its job is still running
		e.off.Store(true)
		waitFor(t, "the source to close on the 409, before the job is cancelled", func() bool { return e.src.closes() == 1 })
		e.off.Store(false)
	}
	gate.set(false)
	sched.ModuleChanged("sensor-passive", false)
	waitFor(t, "the source to close", func() bool { return e.src.closes() == 1 })
	n := e.sink.count()
	pause(t, 80*time.Millisecond)
	if e.sink.count() != n || len(e.src.opens()) != 1 {
		t.Error("the capture kept working after the module was turned off")
	}
	if list, _ := e.svc.Status(t.Context()); list[0].Name == "" {
		t.Error("data of a disabled module must stay readable")
	}
	cancel()
	<-done
}

type switchGate struct {
	mu sync.Mutex
	on map[string]bool
}

func (g *switchGate) Enabled(id string) bool { g.mu.Lock(); defer g.mu.Unlock(); return g.on[id] }
func (g *switchGate) set(v bool)             { g.mu.Lock(); defer g.mu.Unlock(); g.on["sensor-passive"] = v }

func nopLog() *slog.Logger { return slog.New(slog.DiscardHandler) }

// MigrationsUsePrefix: DATA_MODEL rule, checked by effect.
func TestMigrationsUsePrefix(t *testing.T) {
	backendOnly(t)
	storetest.AssertMigrationsUsePrefix(t, "sensor-passive", sp.Migrations, "sp_", storetest.Migration{Module: "core", FS: core.Migrations})
}

// SYS-5: turning the module off and on many times, and moving the capture, leaves no goroutine behind. Not
// parallel: runtime.NumGoroutine counts the whole process.
func TestContract_NoGoroutineLeakAcrossSwitches(t *testing.T) {
	e := newEnv(t, frames(), true)
	e.setInterface("eth0", false)
	gate := &switchGate{on: map[string]bool{}}
	sched := jobs.New(nopLog(), gate, nil)
	if err := sched.Add(jobs.Job{Module: "sensor-passive", Name: "capture", Every: 10 * time.Millisecond, Run: e.job()}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); sched.Run(ctx) }()
	pause(t, 50*time.Millisecond)
	base := runtime.NumGoroutine()
	for i := range 20 {
		prev := len(e.src.opens())
		gate.set(true)
		sched.ModuleChanged("sensor-passive", true)
		waitFor(t, "open", func() bool { return len(e.src.opens()) > prev })
		if i%3 == 0 {
			e.setInterface("eth1", true)
			waitFor(t, "reopen 1", func() bool { return len(e.src.opens()) > prev+1 })
			e.setInterface("eth0", false)
			waitFor(t, "reopen 2", func() bool { return len(e.src.opens()) > prev+2 })
		}
		gate.set(false)
		start := time.Now()
		sched.ModuleChanged("sensor-passive", false)
		waitFor(t, "close", func() bool { return e.src.closes() == len(e.src.opens()) })
		if d := time.Since(start); d > waitBound {
			t.Errorf("stop took %v", d)
		}
	}
	// The goroutines of the last stop and of the closed connections end in their own time, which a starved runner stretches: wait for
	// the count to come back (the loop ends the moment it does), and call it a leak when it has not within leakSettle. A fixed pause
	// (100 ms, then 200 ms) could count goroutines that were still on their way out. The window stays short on purpose: a goroutine that
	// outlives the switch-off by sleeping or waiting on a timeout of its own (a job still alive while the module is off) must fail here.
	const leakSettle = 3 * time.Second
	for deadline := time.Now().Add(leakSettle); time.Now().Before(deadline); pause(t, 20*time.Millisecond) {
		if e.rem != nil { // the link's connections are idle, not leaked: close them before counting (again: a last request may put one back)
			e.rem.client.CloseIdleConnections()
			e.rem.link.Server.CloseClientConnections()
		}
		runtime.GC()
		if runtime.NumGoroutine() <= base+1 {
			break
		}
	}
	if after := runtime.NumGoroutine(); after > base+1 {
		buf := make([]byte, 1<<16)
		t.Errorf("leak: %d -> %d\n%s", base, after, buf[:runtime.Stack(buf, true)])
	}
	cancel()
	<-done
}

// H1: one valid but over-long host name must not stop the others from being recorded.
func TestContract_LongHostnameDoesNotPoisonTheBatch(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", 20)
	zero, bcast := netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255")
	fr := []pktgen.Frame{
		{At: pktgen.T0, Data: pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, pktgen.PCIP, pktgen.MAC{}, pktgen.RouterIP)},
		{At: pktgen.T0, Data: pktgen.ARP(pktgen.Bcast, 1, pktgen.Printer, pktgen.PrinterIP, pktgen.MAC{}, pktgen.RouterIP)},
		{At: pktgen.T0, Data: pktgen.UDPFrame(pktgen.Bcast, pktgen.Phone, zero, bcast, 68, 67,
			pktgen.DHCP(1, pktgen.Phone, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 1, Hostname: long}))},
	}
	e := newEnv(t, map[string][]pktgen.Frame{"eth0": fr}, true)
	e.setInterface("eth0", false)
	e.run()
	waitFor(t, "all three devices", func() bool { return len(e.devices()) == 3 })
	if d := e.device(pktgen.Phone.String()); d == nil || d.Hostname == nil || len(*d.Hostname) > 200 {
		t.Errorf("the phone: %+v", d)
	}
}

// sensor-protocol 5.5: an item the inventory refuses is dropped alone; the rest of its batch is recorded.
func TestContract_OneRefusedItemDoesNotBlindTheBatch(t *testing.T) {
	t.Parallel()
	zero, bcast := netip.MustParseAddr("0.0.0.0"), netip.MustParseAddr("255.255.255.255")
	fr := []pktgen.Frame{
		{At: pktgen.T0, Data: pktgen.ARP(pktgen.Bcast, 1, pktgen.PC, pktgen.PCIP, pktgen.MAC{}, pktgen.RouterIP)},
		{At: pktgen.T0, Data: pktgen.UDPFrame(pktgen.Bcast, pktgen.Phone, zero, bcast, 68, 67,
			pktgen.DHCP(1, pktgen.Phone, netip.Addr{}, netip.Addr{}, pktgen.DHCPOpts{Type: 1, Hostname: "refused-name"}))},
		{At: pktgen.T0, Data: pktgen.ARP(pktgen.Bcast, 1, pktgen.Printer, pktgen.PrinterIP, pktgen.MAC{}, pktgen.RouterIP)},
	}
	e := newEnv(t, map[string][]pktgen.Frame{"eth0": fr}, true, withReject("refused-name"))
	e.setInterface("eth0", false)
	e.run()
	waitFor(t, "the two good devices and the phone's MAC", func() bool { return len(e.devices()) == 3 })
	for _, o := range e.observations() {
		if o.Value == "refused-name" {
			t.Error("the refused observation was recorded")
		}
	}
}

type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}
func (s *syncBuffer) String() string { s.mu.Lock(); defer s.mu.Unlock(); return s.b.String() }

// Dropped packets are summarised in the log, once while the numbers do not change (no spam).
func TestContract_DropSummaryIsLoggedOnceWhileUnchanged(t *testing.T) {
	t.Parallel()
	var buf syncBuffer
	e := newEnv(t, map[string][]pktgen.Frame{"eth1": pktgen.Malformed()}, true,
		withLog(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelInfo})), withSummaryEvery(20*time.Millisecond), withSinglePass())
	e.setInterface("eth1", true)
	e.run()
	waitFor(t, "the summary", func() bool { return strings.Contains(buf.String(), "packets dropped or ignored") })
	// A slow machine can spread the frames over several intervals (one summary per change): wait until the
	// counters stop moving, then ten more intervals with the same counters must log nothing.
	last, stable := buf.String(), time.Now()
	waitFor(t, "stable counters", func() bool {
		if cur := buf.String(); cur != last {
			last, stable = cur, time.Now()
		}
		return time.Since(stable) > 100*time.Millisecond
	})
	n := strings.Count(buf.String(), "packets dropped or ignored")
	pause(t, 200*time.Millisecond)
	if m := strings.Count(buf.String(), "packets dropped or ignored"); m != n {
		t.Errorf("%d summaries after the counters stopped changing, want %d:\n%s", m, n, buf.String())
	}
	if !strings.Contains(buf.String(), "malformed_arp") {
		t.Errorf("the summary has no counters:\n%s", buf.String())
	}
}

// A capture that cannot be opened is retried with a growing pause, not every few seconds forever.
func TestContract_FailingOpenBacksOff(t *testing.T) {
	t.Parallel()
	e := newEnv(t, nil, true)
	e.src.fail = true
	e.setInterface("eth0", false)
	start := time.Now()
	e.run()
	// RetryEvery is 20 ms. Four attempts take at least 20+40+80 = 140 ms with a doubling pause and only 60 ms with a
	// constant one. A loaded machine only makes it slower, so the lower bound cannot fail by chance.
	waitFor(t, "four attempts", func() bool {
		e.src.mu.Lock()
		defer e.src.mu.Unlock()
		return e.src.tries >= 4
	})
	if d := time.Since(start); d < 140*time.Millisecond {
		t.Errorf("four attempts in %v, want at least 140 ms (20, 40, 80 ms pauses)", d)
	}
}
