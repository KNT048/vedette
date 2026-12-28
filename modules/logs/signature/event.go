package signature

import (
	"net/netip"
	"strings"
)

// Event types: what a line says happened, in words the devices of every maker share.
const (
	EventSignin          = "signin"           // OK: accepted or refused
	EventSignout         = "signout"          //
	EventSession         = "session"          // a VPN session got an address of the office network (Assigned)
	EventAccountAdded    = "account_added"    // Object: the account
	EventAccountRights   = "account_rights"   // Object: the account; Action
	EventSettings        = "settings_changed" // Object: what was changed
	EventAccessOpened    = "access_opened"    // a way in from outside: a forwarded port, a VPN user, an open rule; Action when the line says it
	EventConfigExported  = "config_exported"  //
	EventLoggingOff      = "logging_off"      // Action
	EventMgmtChanged     = "mgmt_changed"     // the DNS servers, or how the device is managed from afar; Action when the line says it
	EventScriptAdded     = "script_added"     //
	EventServiceAdded    = "service_installed"
	EventVMOff           = "vm_off"
	EventSnapshotRemoved = "snapshot_removed"
	EventBackupDeleted   = "backup_deleted" // or a virtual machine (Action)
)

// Classes of a sign-in: what the account signed in to.
const (
	ClassAdmin  = "admin"  // the management of the device
	ClassVPN    = "vpn"    //
	ClassServer = "server" // a shell or a desktop
	ClassOther  = "other"  //
)

// Actions: of EventLoggingOff and EventAccountRights always, of the others where the line says it.
const (
	ActionCleared = "cleared" // the logs were deleted
	ActionOff     = "off"     // logging was switched off
	ActionRemoved = "removed" // a log server was taken away; the account was deleted
	ActionAdded   = "added"   // a log server, or a way in, was added
	ActionChanged = "changed" // logs go somewhere else; the account, or a way in, was changed
	ActionGranted = "granted" // administrator rights
	ActionReset   = "reset"   // the password was set by somebody else
	ActionRoot    = "root"    // the account became root
	ActionDNS     = "dns"     // the DNS servers
	ActionManage  = "manage"  // how the device is managed from afar
	ActionMachine = "machine" // a virtual machine, not its backup
)

// Why an event is not sure (Event.Unsure).
const (
	UnsureFrom    uint8 = 1 << iota // the line writes the address twice, differently: From is empty
	UnsureAccount                   // the same for the account
	UnsureCut                       // the line was cut: a field behind the cut is missing
)

// Event is what a line says happened. Type "" is none. Its texts were written by strangers: they are plain, on one line and cut (an
// account at 64 characters, an object at 120), and nothing else is promised about them.
type Event struct {
	Type    string     `json:"type"`
	OK      bool       `json:"ok,omitempty"`
	Class   string     `json:"class,omitempty"`
	Action  string     `json:"action,omitempty"`
	Admin   bool       `json:"admin,omitempty"` // the account it is about is an administrator
	Account string     `json:"account,omitempty"`
	From    netip.Addr `json:"from,omitzero"` // where the person came from; never the device that sent the log
	Object  string     `json:"object,omitempty"`
	Group   string     `json:"group,omitempty"`
	// Assigned is the address of the office network that a VPN session was given.
	Assigned netip.Addr `json:"assigned,omitzero"`
	// Copy: the standby unit of a pair reports what was done on the other one, without the address.
	Copy bool `json:"copy,omitempty"`
	// General: read by the general reader, which knows only words the makers share, not this device's format.
	General bool `json:"general,omitempty"`
	// Taught: read by a rule the box learned from a person's or a model's labels of this source's own lines (modules/logs/learn).
	Taught bool `json:"taught,omitempty"`
	// Form tells the ways a device writes one act apart (a task, and the event of the same task), so that it is not counted twice.
	Form   string `json:"form,omitempty"`
	Weight int    `json:"weight,omitempty"` // how many things one line did (deleting every backup: 3); 0 is one
	Unsure uint8  `json:"unsure,omitempty"`
}

// Weighty says whether an event of this type matters by itself: it is counted in a room of its own and never pushed out by sign-ins.
func Weighty(eventType string) bool {
	switch eventType {
	case EventSignin, EventSignout, EventSession, EventSettings:
		return false
	}
	return eventType != ""
}

// InsideConn is a connection from one address of the office network to another: what the scan reader counts. Dst is zero for none.
type InsideConn struct {
	Src, Dst netip.Addr
	Port     uint16
}

// Reads is what the box reads from a kind of device besides connections.
type Reads string

// What a kind of device is read for.
const (
	ReadsChanges Reads = "changes" // sign-ins, and changes of settings and accounts
	ReadsSignins Reads = "signins" // sign-ins only
	ReadsNone    Reads = "none"
)

// NormAccount is an account as the rules compare it: lower case, without the domain ("OFFICE\Anna", "anna@office.example": "anna").
func NormAccount(account string) string {
	if i := strings.LastIndexByte(account, '\\'); i >= 0 {
		account = account[i+1:]
	}
	account, _, _ = strings.Cut(account, "@")
	return strings.ToLower(strings.TrimSpace(account))
}

var commonNames = func() map[string]bool {
	out := map[string]bool{}
	for _, n := range strings.Fields(`admin administrator root test user guest oracle postgres mysql ubuntu debian centos pi ftp ftpuser www
		www-data web webadmin info support backup operator manager sales office service sysadmin superadmin default demo temp testuser test1
		test123 user1 admin1 vpn vpnuser remote scan scanner printer nagios zabbix git jenkins deploy docker ansible hadoop mail email nobody
		sshd daemon adm monitor student security helpdesk dev sa sql dba tomcat apache nginx ec2-user azureuser cisco ubnt supervisor`) {
		out[n] = true
	}
	return out
}()

// CommonName says whether an account (NormAccount) has a name that many devices have and attackers try everywhere: it is no secret, and
// not the same person on two devices.
func CommonName(who string) bool { return commonNames[who] }

// ActorAddr is the address under which a person is followed: an IPv6 address by its /64 (one computer has them all), an IPv4 address
// as it is. An IPv4 address written as IPv6 is IPv4.
func ActorAddr(a netip.Addr) netip.Addr {
	a = a.Unmap().WithZone("")
	if a.Is6() {
		return netip.PrefixFrom(a, 64).Masked().Addr()
	}
	return a
}

// Place is the part of the internet an address is in: the /16 of an IPv4 address, the /32 of an IPv6 one.
func Place(a netip.Addr) netip.Prefix {
	a = a.Unmap().WithZone("")
	bits := 16
	if a.Is6() {
		bits = 32
	}
	return netip.PrefixFrom(a, bits).Masked()
}
