package signature

import "testing"

// A Windows event number is read only where the format of the line puts it. A user name, a workstation name or a service name is
// written by whoever tried to log on, so the words "EventID=4624" inside one must neither turn a failed logon into a successful one
// nor make any line "the audit log was cleared".
func TestWindowsEventNumberCannotBeForgedByAName(t *testing.T) {
	t.Parallel()
	set := shipped(t)
	const hdr = "<14>Nov  9 10:00:00 SRV-AD Microsoft-Windows-Security-Auditing: "
	names := []string{
		`EventID=4624`, `EventCode: 4624`, `Event ID 1102`, `,"EventID":4624,`, `{"EventID":4624}`, `x\",\"EventID\":4624,\"y`,
		`<EventID>4624</EventID>`, `[NXLOG@14506 EventID="4624"]`, `4624: `,
	}
	for _, name := range names {
		body := "An account failed to log on. Account Name: " + name + " Logon Type: 3"
		// without a number (the old shipper setup): not read by event number at all
		if r := set.Of("windows", hdr+body); r.Profile != GenericProfile || r.Bounded {
			t.Errorf("%q without a number is read as %q", name, r.Signature)
		}
		if r := set.Of("windows", hdr+"4625: "+body); r.Signature != "4625: Failed logon" {
			t.Errorf("%q with a number = %q", name, r.Signature)
		}
	}
	for _, line := range []string{
		hdr + "7045: A service was installed in the system.  Service Name:  EventID=1102",
		hdr + "5722: The session setup from the computer EventID=1102 failed",
		hdr + "The session setup from the computer EventID=1102 failed",
		// inside a string value of JSON, the quotes are escaped
		`{"Message":"Service Name: \"EventID\":1102,","Channel":"System"}`,
		`{"TargetUserName":"a\",\"EventID\":1102,\"b","Channel":"Security"}`,
		`<14>Nov  9 10:00:00 SRV nxlog: {"Message":"x {\"EventID\":1102}"}`,
		`<Event><EventData><Data Name="TargetUserName">&lt;EventID&gt;1102&lt;/EventID&gt;</Data></EventData></Event>`,
		// a parameter value of the structured data cannot hold an unescaped quote
		`1 2026-11-09T10:00:00Z SRV Microsoft-Windows-TerminalServices-LocalSessionManager 1 - [NXLOG@14506 TargetUserName="a\" EventID=\"1102" Channel="x"] text`,
	} {
		if r := set.Of("windows", line); r.Bounded {
			t.Errorf("%q is read as %q", line, r.Signature)
		}
	}
}

// Every layout that a shipper writes the event number in is still read.
func TestWindowsEventNumberIsReadInTheLayoutsShippersWrite(t *testing.T) {
	t.Parallel()
	set := shipped(t)
	const hdr = "<14>Nov  9 10:00:00 SRV-AD Microsoft-Windows-Security-Auditing"
	const want = "4625: Failed logon"
	for layout, line := range map[string]string{
		"NXLog BSD with the number in the message": hdr + "[680]: 4625: An account failed to log on.",
		"the same without a process id":            hdr + ": 4625: An account failed to log on.",
		"RFC 5424 with the number in the message":  `<13>1 2026-11-09T10:00:00Z SRV nxlog - - - 4625: An account failed to log on.`,
		"a name and value at the start":            `EventID: 4625 Subject Account Name: admin.it`,
		"Splunk style":                             `<14>EventCode=4625 ComputerName=SRV`,
		"Snare":                                    "<14>Nov  9 10:00:00 SRV MSWinEventLog\t1\tSecurity\t123\tMon Nov 09 10:00:00 2026\t4625\tMicrosoft-Windows-Security-Auditing\tCORP\\bob",
		"NXLog JSON":                               `{"EventTime":"2026-11-09 10:00:00","Hostname":"SRV","Keywords":-9218868437227405312,"EventID":4625,"Channel":"Security"}`,
		"NXLog JSON in a BSD line":                 hdr + `[680]: {"EventTime":"2026-11-09 10:00:00","EventID":4625,"Channel":"Security"}`,
		"JSON with a quoted number":                `{"Channel":"Security","EventID":"4625"}`,
		"JSON with the number last":                `{"Channel":"Security", "EventID" : 4625 }`,
		"nested JSON":                              `{"winlog":{"channel":"Security","EventID":4625}}`,
		"JSON with another name of the field":      `{"EventCode":4625,"Channel":"Security"}`,
		"event XML":                                `<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><EventID>4625</EventID></System></Event>`,
		"event XML, data first":                    `<Event><EventData><Data Name="IpAddress">203.0.113.51</Data></EventData><System><EventID Qualifiers='0'>4625</EventID></System></Event>`,
		"event XML with its declaration":           `<?xml version="1.0"?><Event><System><EventID>4625</EventID></System></Event>`,
		"NXLog IETF with a long source name":       `<13>1 2026-11-09T10:00:00Z SRV Microsoft-Windows-TerminalServices-LocalSessionManager 1 - [NXLOG@14506 Keywords="1" TargetUserName="a\"b\]c" EventID="4625" Channel="x"] An account failed to log on.`,
		"structured data without a priority":       `[NXLOG@14506 EventReceivedTime="2026-11-09 10:00:00" EventID="4625"] An account failed to log on.`,
	} {
		if r := set.Of("windows", line); r.Signature != want || !r.Bounded {
			t.Errorf("%s: %q = %q", layout, line, r.Signature)
		}
	}
}
