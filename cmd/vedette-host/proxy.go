package main

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/knt048/vedette/host/api"
	"github.com/knt048/vedette/host/ops"
)

// runSetProxy is -set-proxy: install.sh stores the proxy it was given before the bootstrap pulls the images; core reads it from here like
// one set in Settings > Internet access. Standard input: the proxy as host:port ("none" removes it), the user name, the password, one line
// each (empty when there is none), then the company's certificate authority as PEM text, if any. Nothing of it is in an argv.
func runSetProxy(stateDir string, in io.Reader, stdout io.Writer, now func() time.Time) error {
	r := bufio.NewReader(io.LimitReader(in, api.MaxProxyCA+4096))
	line := func() (string, error) {
		s, err := r.ReadString('\n')
		if err != nil && !errors.Is(err, io.EOF) {
			return "", errors.New("-set-proxy: the input could not be read")
		}
		return strings.TrimSuffix(strings.TrimSuffix(s, "\n"), "\r"), nil
	}
	var f [3]string
	for i := range f {
		var err error
		if f[i], err = line(); err != nil {
			return err
		}
	}
	ca, err := io.ReadAll(r)
	if err != nil {
		return errors.New("-set-proxy: the input could not be read")
	}
	var p api.ProxySettings
	if f[0] != "none" {
		host, port, err := net.SplitHostPort(f[0])
		n, perr := strconv.Atoi(port)
		if err != nil || perr != nil {
			return errors.New("the proxy is a name or an address with its port, for example proxy.example.com:3128")
		}
		p = api.ProxySettings{Host: host, Port: n, Username: f[1], Password: f[2], CAPEM: strings.TrimSpace(string(ca)), ChangedAt: now().UTC(), ChangedBy: "install.sh"}
		if p.CAPEM != "" {
			p.CAPEM += "\n"
		}
		if _, why := p.Check(); why != "" { // the sentence names no value
			return errors.New(why)
		}
		if old, err := ops.ReadProxy(stateDir); err == nil && old.Host == p.Host && old.Port == p.Port {
			p.Bypass = old.Bypass // set in the interface, unknown to the script
		}
	}
	if err := ops.WriteProxy(stateDir, "/", p); err != nil {
		return err
	}
	_, err = fmt.Fprintln(stdout, map[bool]string{true: "the proxy is saved", false: "the proxy is removed"}[p.On()])
	return err
}
