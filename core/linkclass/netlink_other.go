//go:build !linux

package linkclass

import "errors"

// SystemNetlink is the kernel's link dump; there is none here.
func SystemNetlink() ([]NetlinkLink, error) {
	return nil, errors.New("linkclass: no netlink on this system")
}
