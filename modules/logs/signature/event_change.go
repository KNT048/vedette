package signature

import (
	"regexp"
	"strings"
)

// changeType reads the words a device describes a change with and names the sensitive kind of it, when they say one: a change of
// settings stays one otherwise. The words are those the makers share. A removal is only said of logging: taking a forwarded port or a
// scheduled script away opens nothing.

type wordTest struct {
	lits []string // in lower case: the pattern runs only on a text that has one
	re   *regexp.Regexp
}

func words(pattern string, lits ...string) wordTest {
	return wordTest{lits, regexp.MustCompile(pattern)}
}

func (w wordTest) match(text, low string) bool {
	return containsAny(low, w.lits) && w.re.MatchString(text)
}

func containsAny(s string, lits []string) bool {
	for _, l := range lits {
		if strings.Contains(s, l) {
			return true
		}
	}
	return false
}

var (
	wordsComment = words(`(?i)comment|description`, "comment", "description")
	wordsGone    = words(`(?i)\b(removed?|deleted?|delete|disabled?|deactivate|no logging)\b`, "remov", "delet", "disable", "deactivate", "no logging")
	wordsAdded   = words(`(?i)\b(add(?:ed)?|create[d]?|set)\b`, "add", "create", "set")
	wordsOff     = words(`(?i)disabled?|no logging (?:on|trap)`, "disable", "no logging")
	wordsNew     = words(`(?i)\b(add|added|create[d]?)\b`, "add", "create")
	wordsEdited  = words(`(?i)\b(edit|edited|change[d]?|modify|modified)\b`, "edit", "change", "modif")

	wordsExport = words(`(?i)(diag_backup|(?:config\w*|settings|backup)\b.{0,30}\b(?:download\w*|export\w*)|(?:download|export)\w*\b.{0,30}\b(?:config\w*|settings|backup))`,
		"diag_backup", "download", "export")
	wordsLog = words(`(?i)\b(syslog|log(?:ging)?[ \-.](?:server|host|forward\w*|setting\w*|daemon|remote|action|rule)|remote log\w*|logging (?:on|host|trap|buffered))\b|^log\.`, "log")
	wordsDNS = words(`(?i)(?:^|[^a-z])(dns[ \-]?(?:server|setting|forward)\w*|name-server|system\.dns|ip dns|ip name-server|dns-setting|system_general\.php.*dns|dns changed)\b`,
		"dns", "name-server")
	wordsScript = words(`(?i)\b(scheduler|scheduled (?:task|script|job)|auto-?script|automation-(?:stitch|action)|cron ?(?:job|tab)?|event-options|event manager applet|kron)\b`,
		"schedul", "script", "automation-", "cron", "event-options", "event manager", "kron")
	wordsMgmt = words(`(?i)\b(remote (?:management|administration|admin)|management (?:access|interface|port|service)|ip service|allowaccess|admin-s?port|interface-management|(?:ssh|https?|telnet|web ?admin|winbox) (?:service |access )?(?:was )?enabled|system services (?:ssh|telnet|web-management)|system_advanced_admin|webgui|transport input|ip http (?:secure-)?server)\b`,
		"remote", "management", "ip service", "allowaccess", "port", "enabled", "system services", "system_advanced_admin", "webgui", "transport input", "ip http")
	wordsAccess = words(`(?i)(port[ \-]?forward|dst-?nat|destination[ \-]nat|nat destination|firewall[\._]nat|firewall_nat|ip nat inside source static|virtual (?:ip|server)|\bvip\b|ppp secret|vpn user|\bany[ \-]+any\b|permit ip any any|firewall_virtual_ip)`,
		"forward", "nat", "virtual", "vip", "ppp secret", "vpn user", "any")
	wordsAccount = words(`(?i)(system_usermanager|system login user|\b(?:administrator|admin account|user account)\b)`, "system_usermanager", "system login user", "admin", "user account")
)

// changeType sets the type, action and admin of a change of settings from its object.
func changeType(e *Event) {
	o := e.Object
	if o == "" {
		return
	}
	low := strings.ToLower(o)
	gone := wordsGone.match(o, low)
	switch {
	case wordsComment.match(o, low):
	case wordsExport.match(o, low):
		e.Type = EventConfigExported
	case wordsLog.match(o, low):
		e.Type, e.Action = EventLoggingOff, ActionChanged
		switch {
		case wordsOff.match(o, low):
			e.Action = ActionOff
		case gone:
			e.Action = ActionRemoved
		case wordsAdded.match(o, low):
			e.Action = ActionAdded
		}
	case wordsDNS.match(o, low):
		e.Type, e.Action = EventMgmtChanged, ActionDNS
	case !gone && wordsScript.match(o, low):
		e.Type = EventScriptAdded
	case !gone && wordsMgmt.match(o, low):
		e.Type, e.Action = EventMgmtChanged, ActionManage
	case !gone && wordsAccess.match(o, low):
		e.Type = EventAccessOpened
		switch {
		case wordsEdited.match(o, low):
			e.Action = ActionChanged
		case wordsNew.match(o, low):
			e.Action = ActionAdded
		}
	case wordsAccount.match(o, low) && wordsNew.match(o, low):
		e.Type, e.Admin = EventAccountAdded, true
	}
}
