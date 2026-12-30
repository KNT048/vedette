# Inventory contract

> Tier: standard · Stories: S-INV-1…5 · Tables: `inv_*` ([`docs/DATA_MODEL.md`](../../docs/DATA_MODEL.md) 4.2, 5.1)

Inventory is the one list of devices and the software they run. Sensors, agents and people report through `core/observe` and the
inventory service; everything else reads devices and software lines through inventory's Go ports, never its tables.

## Endpoints

| Route | Minimum role |
|---|---|
| `GET /inventory/devices`, `/inventory/devices/{id}`, `/inventory/devices/{id}/sources`, `/inventory/possible-same`, `/inventory/catalog`, `/inventory/export.csv`, `/inventory/import-template.csv`, `/inventory/identity/gates`, `/inventory/recog` | viewer |
| `POST /inventory/devices`, `POST /inventory/box/check` (the box reads its own packages now), `PATCH`/`DELETE /inventory/devices/{id}` (`?agent=stop` admin, INV-59), `POST /inventory/devices/{id}/approve`, `…/suspicious`, `…/ignore`, `…/suggestions/{kind}/dismiss`, `…/software`, `…/differs/{field}/use`, `…/differs/{field}/keep`, `…/replaced/{rid}/dismiss`, `…/identity/{field}/not-this` (and `…/not-this/undo`), `PATCH`/`DELETE /inventory/devices/{id}/software/{sid}`, `POST /inventory/import`, `PUT /inventory/notify-new` | operator |
| `GET`/`PUT /inventory/settings`, `PUT /inventory/recog` (`GET` is viewer), `POST /inventory/identity/gates/{source}/{field}/reset`, `PUT /inventory/devices/{id}/sources`, `POST /inventory/devices/{id}/merge`, `GET /inventory/devices/{id}/merge-preview`, `POST /inventory/devices/{id}/split`, `POST /inventory/devices/{id}/keep-separate` | admin |

The other `/inventory/*` routes belong to the modules that serve them: `/inventory/agents/*` (agent-intake), `/inventory/snmp/*`
(sensor-active), `/inventory/sensors/*` (sensor-passive). Shapes: `web/src/features/inventory/contract.ts`.

A person's write that changes what findings reads of a device answers `outcome` (`core/outcome`, zod `web/src/lib/outcome.ts`): what
came of it for the devices' findings. Inventory never imports findings: the binary gives it `Config.MatchOutcome` (findings' `Settle`,
`cmd/vedette` `matchOutcome`), and the handler runs the write through it (`withOutcome`, `outcome.go`) with the device the person acts
on; the write returns the devices its events ask findings to match (`matchAsked`: `inventory.software.changed`,
`inventory.match.changed`, discovered or updated with `match`, noted by `announceTx` and `publish` once the transaction commits), and
findings matches them in the request. The routes: `POST /inventory/devices`, `PATCH /inventory/devices/{id}`, `POST`, `PATCH` and
`DELETE /inventory/devices/{id}/software/{sid}` (DELETE answers 200 with the outcome), `PUT .../sources`, `POST /inventory/box/check`,
`POST .../differs/{field}/use`, `.../ignore`, `.../merge`, `.../split`. CSV import is left out (bulk; the reader matches its devices).
The census `TestOutcome_EveryMatchWriteSaysWhatCameOfIt` holds it. `OthersChangedSoftware` says whether the software history of
devices has a change since a time that is not the person's request (`write` records the id range each of the request's transactions
wrote, read inside the transaction; read later, by the instant of the person's rows), for findings' `other_changes`; other changes of
match input (a sensor's OS) are not counted. Without `MatchOutcome` the writes answer no outcome.

## Invariants

IDs are stable (code comments cite them); a retired ID is not reused. Where one function holds a rule, the line names it and the
detail is in its doc comment.

**Writing**
- **INV-1** Observations are append-only (a trigger refuses changing a value). A device field's value is the winning observation
  by the precedence of DATA_MODEL 5.1 (`merge.go`), written only by `RecomputeAsset` in the same transaction.
- **INV-2** Every write to `inv_*` goes through `inventory.Service`.
- **INV-16** At most 32 observations per (device, field, source); `Record` trims the oldest in the same transaction.
- **INV-17** An address the box answers for itself (the honeypot decoys, `Config.BoxOwnedIPs`) is never a device: observations
  and lists for it are dropped.
- **INV-22** Text from sensors and agents is untrusted: `cleanText` drops control, format and invisible characters.
- **INV-23** Open services are written only by `ReplaceServices` (replaces the source's rows within its scan scope and address)
  and `AddServices` (adds, never deletes). Services no source reports for 90 days are deleted.
- **INV-43** Only source `snmp` may name an existing device directly in its hint (an answer from that device's read address).

**The box**
- **INV-3** Exactly one device is the box (`is_box`), created at install with its own package list; it cannot be deleted
  (409 `box_device`) or have its sources switched. It reads its own packages and ports every hour (`BoxEvery`); its device page
  shows that as its agent row (last and next read) with Check now (`POST /inventory/box/check`, operator).

**Identity: one machine, one device**
- **INV-29** A switch, router, access point or firewall seen only by MAC joins exactly one device with an address that does not
  state otherwise (`sameDevice`): by the same host name, by the chassis MAC that is the base of the device's MAC block, or (rule (a))
  by the management address it states (an LLDP or CDP address, INV-63) when that is the main address of a device whose card a sighting
  confirmed there (`ip_mac`, INV-64) and that card has the IEEE maker of its own MAC. A card seen at an address of its own whose MAC is
  the chassis MAC such a join left on a device with an address is that device's card (`chassisCard`): its address and MAC become one
  of the device's other addresses, and the device's main address stays. A device without an address that claims an address a device
  holds (a router's port announcing the router's address, the source of a CDP frame) is that device's card (`claimCard`) only when its
  MAC is of that device's own block: the first five bytes of the card confirmed at its address, of its MAC or of a chassis mark;
  any other MAC is recorded only. An address a device is about to take (an intended claim: an ARP probe, a DHCP request in the
  selecting state) never joins: a new device of the same batch set to an address another device holds is an address conflict
  between two machines, and both stay listed. `TestClaims_TheRouterIsOneDeviceInEveryOrder`, `TestClaims_AManagementAddressJoinsTheDeviceThatAnswersThere`.
- **INV-75** **A join never sends an added device back to Not added.** When a join rule (any of INV-29, INV-31, INV-35, an agent's row, a
  shared MAC) puts an approved, watched row into one nobody approved, the kept row is approved, with the time of the approval, and the
  merge audit row says so; no `inventory.asset.approved` goes out, and a kept row made in the same batch is announced without `notify`. It does not when either row is marked unknown (a person decides), when
  the approved row is ignored, or onto the box. `TestClaims_AnAddedRouterStaysAddedWhenItsCardsJoin`, `TestAJoinCarriesTheApproval`,
  `TestClaims_TheApprovedRowsOwnMACAlreadyReachesIt` (why it opens nothing to a forged MAC),
  `TestClaims_AnAddedRouterIsNotAnnouncedAgain`.
- **INV-76** (S-INV-3; `moved.go`, `inv_moved`) **The id of a joined device leads to the device it is now.** Every join, a rule's or a
  person's, records it in the same write, and a later join moves it on, so the answer is always a device that is there. `GET
  /inventory/devices/{id}` of a joined device is 404 `not_found` with `merged_into`, and the device page opens that device. A device a
  person deleted has none, a split that gives the id back ends it, and the row goes with the kept device or after 400 days. No
  other route follows it: a write to an id that is gone stays refused. `TestContract_INV76_*`.
- **INV-31** Two rows with private (locally administered) MACs and the same specific host name are one machine (`sameMachine`).
- **INV-35** An address is an attribute, never the identity: a device added by hand binds a sensor's MAC at its address only when
  that is a burned-in MAC, the address was confirmed by a person within 72 hours, and it is the first and only MAC seen there.
- **INV-34** What the join rules cannot decide, a person does: "possibly the same device" pairs, merge, and keep separate
  (`inv_separate`; a kept pair is never offered again). A device added by hand without any address and a found device that run
  the same OS or firmware at the same version or build are offered as such a pair (`same_os`): nothing on the wire ties them. It
  is offered only when that found device is the only one running that release (devices a person kept separate from it left out):
  a fleet of hosts at one build is normal, and the reason says what matched (the same OS, version and build).
  A host name suggests too, never joins: a device added by hand (no MAC, no agent) and each found device whose host name an agent,
  SNMP or the passive sensor read as the same machine name are offered (`same_name_hand`; a scan's reverse-DNS name never counts, and
  the reason says who read the name: "its agent says so", "it says so over SNMP", "it announced that name on the network"). The
  machine name for a suggestion also accepts the names Windows makes at install (`DESKTOP-`, `LAPTOP-`, `WIN-` and 7 to 11 random
  characters); the join rules keep the strict name. A burned-in row and a private-address row of one such name that were never online
  together are offered (`rotating_name`). Two rows that state a different kind of device (a person's, an agent's or SNMP's; a scan's
  guess never counts; computers, servers and storage are one group, as are network, security and wireless gear) are never offered by
  name, model, OS or added address, and never joined by the same-name rule; a card, an agent or a chassis join ignores kinds.
- **INV-57** A device has one main address (`inv_asset.ip`/`mac`) and any number of other addresses (`inv_asset_address`). An IP or
  a MAC has one home (selfcheck `inventory.address_has_one_home`). The main address is the one the Devices list and the device
  page show, and the one runs and SNMP reads go to. A burned-in main card seen at another address within 10 minutes of answering at its
  main address has both: the other address becomes an address of the main card (`main_card`), and later sightings at either, in
  any order, never move the main address while the main address answers (within 72 hours, since the card was first seen at the
  other). Where the card stays at the other address and the main address stops answering, the other becomes the main one once and
  the old one stays listed. A card seen at a new address later than that moved (DHCP), and the main address follows it; an agent,
  a device an agent is bound to and a private MAC follow their reports as before. Another MAC seen at an address of the main card
  is another machine. An address a device only states (INV-63) never moves an address and acts only on a device without one; a card
  of one of the device's other addresses seen at its main address confirms it when the card is of the device's own block (INV-64). A person can merge devices (preview first) and split an
  address off into its own device. A person's merge of a device added by hand whose address no sensor ever confirmed takes the merged
  device's confirmed address as the main one and keeps the typed address as another address. A person's merge keeps what each merged device brought (`inv_merged_from`,
  `inv_merged_reading`): splitting off that device's interface gives it back with its id, its origin (a device added by hand
  stays added by hand), its name in Vedette, its maker, model, host name, type and OS (at least the strongest observation of each
  series when there are more than the record holds), and its software readings (a line it brought whole goes back whole, with its
  id and history), so its findings follow its software again; the kept device gets back its own name, and the type and OS a person
  set on it, when the merge changed them and nobody changed them since. The preview lists
  the type and OS rows also when only one device states them (the other's type as the rules guess it, or none).
- **INV-63** (S-INV-3) **An address a device states about itself never moves an address.** The passive sensor sends three kinds by
  MAC alone (`observe.SelfIP`: the device's own IP packet says it is at the address; `observe.StatedIP`: a frame states it, as an
  LLDP or CDP management address does; `observe.IntendedIP`: the address the device is about to take, an ARP probe's target or a
  DHCP request in the selecting state); any other source, a hint with an address, an agent or a device, or a value that is not an
  address a host can hold (`observe.ClaimableAddr`: no link-local, multicast or reserved address) is refused at the boundary, and a claim of an address the box answers on is dropped (INV-17). A claim finds
  the device by its MAC as a MAC observation does (a new device when none) and is stored in `inv_address_claim` (at most 16 per
  device), never as an observation or a field. It acts only on a device without a main address: that device takes a free local
  address it claims (self: confirmed, its MAC the card at the address; stated or intended: unconfirmed, no card), and a later binding at the
  address (ARP, DHCP, a scan, an agent) takes it as from any device. On a device with an address, or an address another device holds
  (main or other), or one outside the local networks, it is evidence only: the join rules read a self or stated one (INV-29) and the To review row of a
  device without an address says why (`no_address`: the address it states and the device that holds it, one outside the local
  networks, or only its card seen); such a device stays listed. A device that loses an address to a binding runs the join rules on
  its self and stated claims in the same write (`withClaimants`). A main address only claimed is judged by the sweeps since the claim
  (`sweptAwayAt`). `TestClaims_NeverMoveAnAddress`, `TestClaims_AFreeAddress`, `TestClaims_TheBoundary`, `TestClaims_ToReviewSaysWhy`,
  `TestClaims_AProbeOfAHeldAddressKeepsTwoDevices`.
- **INV-64** **The vendor-card checks read the card a sighting confirmed at the address, never a statement.** `inv_asset.ip_mac` is
  the MAC whose sighting last confirmed the main address: set only by `confirmIP` and the confirming move of `claimIP` (a sighting
  with a MAC of the device: its MAC or one of its other addresses'; one without a MAC leaves it), and by a card of one of the
  device's other addresses seen at the main address when that card is of the device's own block (`anchored`). A new main address
  clears it (trigger), as does its card leaving the device. `MatchInput`'s `MAC`, `matchView` and `syncStatedOS` read it: empty, no
  new announcement counts (`announcedOS`), for matching or as a software line; the OSes that already counted stay, frozen at their
  floors (INV-44). Selfcheck `inventory.ip_mac_is_the_devices_card`.
  `TestClaims_TheCardCheckReadsTheConfirmedCard`, `TestClaims_ACardAtTheMainAddressConfirmsIt`.
- **INV-65** What a device says about itself in a short text (its SNMP description and object id, from the answer of a read the box made with the customer's settings; and what it announces on the network, which the passive sensor hands over by the MAC of the card that said it, role `passive`: the LLDP system description (`lldp`), the CDP software version (`cdp`), one allow-listed mDNS TXT key per row as `key=value` (`mdns`: `model`, `osxvers`, `am`, `md`, `ty`, `product`, `usb_MFG`, `usb_MDL`, `mfg`, `mdl`), the vendor class of a DHCP request (`dhcp60`: read, never kept) and the `SERVER` line of an SSDP announcement or search answer from an on-link sender (`ssdpserver`, read against `http_servers` like a web page's Server line, at most 2 rows); a passive text never makes a device: a card no device has is counted and dropped, `TestPassiveSaysNeverCreateDevicesOrObservations`) is read against Recog's fingerprints (`core/recog`, data `content/recog`) into a **suggestion** for a person; it is never a fact. One reading is not a suggestion: the maker and system sensor-active takes from the fingerprints of a device's answer to the box's own SNMP read (sensor-active INV-10b) are that answer's, recorded with source `snmp` and matched like a layout's, because the device itself stated them to a read the customer set up; every other text of another kind stays a suggestion, and an announcement of a system counts on its maker's card only (`modules/sensor-active/snmpsystem.go` is on the reviewed list of `TestRecogIsReadByNoMatchingCode`). **The box's own scan** also hands over, for a device's own address only (never the external scan), the `Server` line of its web ports and of its RTSP port (kinds `httpserver` and `rtspserver`, role `scan`, kept like the others at most 2 and 1 rows, with addresses, host names, MAC addresses and serial numbers taken out as far as they can be told from the product's name: a version that looks like a private address is taken out too, `maskIPv4`) and the text of the sign-in prompt of its web ports (`httprealm`: read and never kept, like `dhcp60`, because a person typed it); only that role may send these kinds. They are read against Recog's `http_servers`, `http_wwwauth` and `rtsp_servers`: only what a fingerprint states of the hardware is taken (the maker, the model, the device word), never a system and never the software a line names (`TestBannerMakerOnlyFromHardware`), and never above 0.8 (a prompt 0.6). An object id is also read against our table `content/recog/sysobjid.tsv`: the product line of its sub-tree (field `family`: information only, never a value a person confirms, `TestFamilyIsNeverConfirmable`, left out when the device's maker, model or system already names it) and, from a product node of a maker's public MIB, a model at most "Possibly" that is not shown when another text of the device names another model (`TestGeneratedModelHiddenWhenAnotherModelIsStated`); two texts that name one system at two versions offer no system (`TestDisagreeingVersionsGiveNone`). Migration 0015 adds the role and the field. **A UPnP description** (`upnpdesc`, role `scan`, sensor-active INV-47): the fields sensor-active read from the description a device's root device announced at its own address, as "manufacturer=…; modelName=…; modelNumber=…; version=…; deviceType=<type:n>" (at most 2 rows, 30 days). No Recog file reads it: `readUPnPDesc` (`upnpdesc.go`) gives the maker (its company form left out), the model (the model name, with the model number when the name does not hold it), a firmware "<model> firmware <version>" and the type a standard device type names (an Internet gateway a router, a printer, a camera, an access point; a media server or renderer names nothing), all "Likely" (0.9), confirmed like any suggestion. A root whose maker or model names the UPnP or media software, not the machine (`upnpStacks`: MiniDLNA, Windows Media Player's sharing, Kodi, Plex, Jellyfin, Gerbera, Rygel, Serviio, Twonky, Universal Media Server, miniupnpd's OS-name defaults, …) keeps and gives its device type only (`TestUPnPSoftwareStackNamesNoMaker`: a NAS serving MiniDLNA never gets the maker "Justin Maggard" or "Microsoft"). Redaction is value by value: a value that the device's own names or the rules of any text would change is dropped whole (`TestUPnPDescriptionDropsAValueRedactionWouldChange`). `UPnPPolicy` (`upnppolicy.go`, `AskPolicy(id, "upnp")`) is the gate the box reads before it asks (INV-70: reading a device's firmware is no scan, so a fragile device and one of unknown kind are read too, at most once a day; not excluded, not ignored, not turned off or set to never, not in doubt, an admin's switch not off, suggestions on; `TestUPnPPolicy`), `DeviceOfCard` the device of a card and the address bound to it. `TestUPnPDescriptionIsASuggestion`.
  The texts live in `inv_says` (kind bound to the role that sends it, `observe.SaysAllowed`; at most
  2 rows per device and kind, 8 for mDNS; shorter than 200 bytes, a text at the cap or marked cut is neither kept nor read; what is
  kept is redacted to the standard of a text that may later be read outside the box (`redact.go`): first what the fingerprint says
  names the machine, then the device's own names (below), then MAC addresses with or without separators (12 hex digits alone, also
  after "_" or "-"), IPv6 addresses, a mail address or a user at a host ("admin@acme.net", "user@pc-anna"), host names (a
  dotted word ending in letters, unless a product name of two labels beginning in upper case such as "Node.js" or "ASP.NET", a
  reverse-DNS software name or a word with a label of digits only: "files.acme.net" and "nas.contoso.io" are taken out,
  `TestRedactHostNamesWithProductSuffixes`), serial numbers (a Server line keeps the label with the value "-", a
  description loses both) and the `ser= loc= uuid= mac= name= host=` pairs; an IPv4 address is taken out wherever it stands, public or
  private, unless its place shows a version (`versionQuad`): glued to a letter or continued by one ("v10.2.1.9", "10.2.1.9-57sv"),
  after a model token, a version word or a reverse-DNS software name across one space, " : " or "/" ("GXP1610 1.0.4.152",
  "snomD785/10.1.73.16", "Version 10.1.2.3"), or a public number after a product word and "/", "-" or "_" ("Boa/0.94.14.21");
  a private, loopback, link-local or shared address after a space is always taken out unless a version word stands before it
  (it stays only glued by "/" or " : " to a model token, or after a version word: "DESKTOP-PC7 192.168.1.20" and "WXC-500
  192.168.0.1" lose it, `TestRedactPrivateAddressAfterASpace`); "at 203.0.113.5", "proxy/192.168.1.5" and "dev-192.168.1.5" are
  taken out. The same address rules apply to the descriptions (SNMP, LLDP, CDP) as to Server lines; an mDNS row is one value a
  person can set, so a row that any of these rules or a name would change is dropped whole, never kept masked
  (`TestMDNSRowWithAnIdentifierIsDropped`). A recall gate pins how many of Recog's own examples lose their read to it
  (`TestRedactionKeepsRecogReads`: `http_servers` 10 of 752, `rtsp_servers` 2 of 15, `snmp_sysdescr` 23 of 1718, `sip_user_agents` 16 of 102; each is a token
  that is itself an address, a MAC, a serial or a host name);
  **own names**: before a text is kept, every name the device gave itself or was given (its host name, every host name a source
  heard it state: LLDP/CDP system name, DHCP option 12, mDNS, NetBIOS, a reverse lookup; the name a person gave it) is masked as a
  whole word, case aside, 3 characters or more, a host name also by its first label, in every text of that device, unless the word
  is a maker Recog's data names or the device's own maker or model from any source (its OUI included): "FPT RouterOS ..." keeps
  "- RouterOS ...", the default "MikroTik RouterOS ..." keeps its maker (`TestOwnNamesMasked`, `TestOwnNamesNeverKept`). The
  device and its names are read before the single writer is taken and the text redacted and read then; inside the writer the
  device is found again and a text whose device or names changed in between is redacted again there. A name learned after a text
  was kept is masked in it too (`remaskSays`, one function every write of a name calls: a host name a source heard, in `Record`; a
  person's name, in `patchTx`; a merge, in `joinSays`, with the names of the device that joins): the row keeps its heard times
  under its new hash (two that become one are one row), an mDNS row that held the name is dropped, and the changed kinds are read
  again (`TestLateNameMasksKeptTexts`); a DHCP vendor class is read and never
  kept; deleted 30 days after last heard, a web request's family 7 days (`WebUATTL`, one `CASE` in the prune statement), `PruneSays`: the housekeeping job `says-prune`, audit `inventory.says_pruned`), what was read in `inv_recog` (one row per field:
  vendor, model, os, hint; replaced when its text changes, removed with it by every path that moves or drops a text: merge `joinSays`,
  split `splitSays`, delete by cascade), "Not this" in `inv_recog_dismissed` (keyed by field and value: a changed value is a new
  suggestion; survives a new revision), the switch and the revision of the last pass in `inv_recog_state`.
  Kinds, their sender, their Recog file and their cap (`TestSaysKindTable` fails when a kind of `observe.SaysKinds` lacks a row, a file
  decision, a cap, a place in the suggestion order, the page's words or the API enum):

  | Kind | Role | Read against | Kept rows | Redaction |
  |---|---|---|---|---|
  | `sysdescr`, `sysobjid` | `snmp` | `snmp_sysdescr` (+ `snmp_sysobjid`, `sysobjid.tsv`, PEN) | 2 each | description |
  | `lldp`, `cdp` | `passive` | `snmp_sysdescr` | 2 | description |
  | `mdns` | `passive` | `mdns_device-info_txt` | 8 (one per key) | description |
  | `dhcp60` | `passive` | `dhcp_vendor_class` | 0 (read, never kept) | none: not kept |
  | `ssdpserver` | `passive` | `http_servers` | 2 | Server line |
  | `sipua` | `passive` | `sip_user_agents` (never above 0.8) | 2 | Server line |
  | `webua` | `passive` | none: the token is the reading (an OS family, never confirmable) | 4, 7 days | none: one of six tokens |
  | `httpserver` | `scan`, `passive` | `http_servers` | 2 | Server line |
  | `rtspserver` | `scan` | `rtsp_servers` | 1 | Server line |
  | `httprealm` | `scan` | `http_wwwauth` | 0 (read, never kept) | none: not kept |

  `TestPassiveKindRoleBinding` (every kind x every role; a passive text with no MAC is dropped; a device's second card finds the device),
  `TestPassiveKindsLifecycle` (cap, 30 days, merge, split, delete for `lldp`, `cdp`, `mdns`, `ssdpserver`),
  `TestPassiveKindsReadAgainAfterADataUpdate`, `TestDHCP60NeverStored`.
  **Headers** (the passive sensor, SPAN switch `headers`, on by default): `sipua` is the User-Agent of a SIP request a phone sent
  itself, read against Recog's `sip_user_agents` (and our overlay's Yealink row) into a maker, model and firmware, at most "Possibly",
  confirmable as any suggestion (`TestSIPUASuggestionThroughConfirm`); `webua` is only a family token, one of `Microsoft Windows`,
  `Apple Mac OS X`, `Apple iOS`, `Google Android`, `Linux`, `Google Chrome OS` (any other text is dropped), read as an OS family with no
  version at 0.5, never a maker, a model or a type, never confirmable (the page says "Seems to run ..." with no Confirm and no Edit
  first, `TestWebUANeverConfirmable`); when the tokens of a device's rows of the last 7 days name two families or more (one card for
  several systems: a NAT, a proxy, virtual machines) the reading is none, and the rows stay as the memory of it until they expire, so
  the rule lifts by itself (`TestWebUAManyFamiliesGiveNothing`); `httpserver` from the passive sensor is the Server line of a reply of
  an on-link web server, the same kind as the scan's: the key (device, kind, text) makes a text both sent one row, whose role is the
  sender that kept it first, whose card is the passive sensor's and whose first and last heard times are the earliest and latest of
  both (`TestPassiveServerLineIsTheScanRow`; a web server's software alone renders nothing). `TestHeaderKindsLifecycle` (caps, 7 and 30
  days, merge, split).
  **Redaction revision**: the rules above are named by `redactRevision`; when it changes (or was never recorded) the job `recog-pass`
  first redacts every stored row again (`RedactPass`: pages of devices, each its own transaction; a changed text keeps its heard times
  under its new hash, two that become one are one row, an mDNS row that would change goes, the kinds that changed are read again; audit
  `inventory.says_redacted`; `TestRedactPassRedactsOldRowsOnce`). `redactAgain` is what any feature that hands a kept text to anyone
  must send, called at send time: it is idempotent over every Recog example of the kept kinds (`TestRedactAgainIsIdempotent`).
  **No code that matches
  findings, chooses scan policy, decides a kind, builds exposure, mitigation or an AI context reads any of it or imports
  `core/recog`**: `TestRecogIsReadByNoMatchingCode` (AST over the repository, reviewed lists) and `TestRecogOnOffReplayIsByteIdentical`
  (`cmd/vedette`: the same inputs through the real wiring with the switch off and on give the same match input, rows, findings and
  questions). The page (`Detail.Suggestions`) shows a field only where no person and no source holds a value (nmap's guess and a
  passive hint are not statements), not rejected (a person's "Not this", the shared rejection of INV-67: a dismissed value is hidden
  by its value key, so another version of a dismissed system whose name ends in a version stays hidden, which the OS editor corrects), not older than 30 days, not
  of a denied fingerprint (`content/recog/deny.txt`, checked at read time), while `inv_recog_state` `enabled` is not `false` (`PUT /inventory/recog`, admin, audit
  `inventory.suggestions_switch`: effective at once; the same switch withdraws or applies again what Recog applies, INV-67), and not a
  field Recog applies to the device (it is on the identity line already, INV-67). **Confirm is no route of its own**: the page sends `PATCH /inventory/devices/{id}`
  with the ticked fields of the suggestion (maker, model, OS, type), the request the editors send, so what it leaves is what typing leaves
  (INV-41, INV-66; `TestConfirmEqualsTyping`). A system without a version (`os_confirmable` false) is shown, never confirmable: as a
  person's OS it would replace what the device's agent, SNMP answer and LLDP state later (`MatchInput`). The type is read from what the
  fingerprint says of the hardware only, never from an operating system's device word. A maker is also read from the enterprise number of
  the object id (IANA's registry, `content/recog/pen.tsv.gz`, source "SNMP object id"), always as "Possibly" (certainty 0.6): the
  registrant of a number made the MIB, nearly always the maker but not for an SNMP agent, an operating system or a chip vendor's stack,
  whose numbers (`agentPENs`: UCD, Net-SNMP, SNMP Research, AGENT++, CMU, bsnmpd, airOS, FASTPATH, Windows, VMware) give none; a number or sub-tree whose registrant does not make the devices is read from our own table first (`content/recog/pen-successor.tsv`: today's maker of a bought company's number, "Juniper Networks" for NetScreen, or none for a consortium's number, a licensed stack, a split line or an operating system's number). A fingerprint's operating-system vendor that makes no machines (`osOnlyVendors`: Microsoft, FreeBSD, Red Hat, VMware ...) and any service's vendor (an SNMP agent, a DHCP client) are never the maker. `RecordSays` (`observe.SaysSink`) derives
  before it takes the writer; `RecogPass` (job `recog-pass`) reads the kept texts again when the revision of the data, overlay, deny
  list and rules changed; the stored SNMP answers are handed over by sensor-active (`RecogPassNeeded`/`RecogPassDone`, source `snmp`).
  `inv_says` and `inv_recog` are `skipAll` in the export policy, in no CSV, support export or AI context; `inv_recog_dismissed` is exported.
  Not this of a suggestion (`POST …/suggestions/{kind}/dismiss`) writes the shared rejection of each value the card showed, for Recog
  and every source ranked below it (INV-67), as well as its own row; a reading of the same text that another card shows or a stronger
  source holds is not rejected (`TestNotThisRejectsOnlyTheFieldsTheCardShowed`); a card that is not shown is 404.
- **INV-66** A person's maker and model of a device (`PATCH /inventory/devices/{id}` `vendor`, `model`; `setIdentityTx`, audit
  `inventory.set_vendor`/`set_model`, `clear_vendor`/`clear_model`): trimmed, 1 to 100 printable characters without `<` `>` (400
  `bad_vendor`/`bad_model`), `""` clears. Each is a manual observation, one per field (the person's previous one goes, every source's
  older and weaker value stays in the list, INV-1), which outranks every source like a person's type, so `RecomputeAsset` makes it the
  device's value on every page, in its name and in the identification rules' guess (maker). **What matching reads of a person's model
  is narrower than what the page shows** (`personsModel`, `TestPersonsModelNeverHidesTheDevicesOwnFinding`): where the device states
  no model (no SNMP answer, agent or LLDP statement of its own) the person's model is `MatchDevice.Model`, as a model any other source
  gives is, so findings' series and hardware rules read it (`otherSeries`, hardware notes) and it can add or narrow; where the device's
  own statement is another model, that statement stays `MatchDevice.Model` and keeps deciding, whatever the person kept on the page
  (INV-47 shows the difference to Use or Keep), because a claim nobody verified must not hide a finding the device's own model
  supports. A person's model never becomes `SNMPModel`, the trusted model of the closing gate (`trustedModel`), and never disables it
  (unlike a person's OS, `deviceSays` does not read it). `MatchDevice.ModelCorrection` names the person ("op@x set the model to MX480
  on 17 Nov 2026", with "; the device states EX4300-48T, which decides" when it is overridden). The maker reaches nothing but the page.
  It never changes the OS, the software lines or the type. A change that moves the value matches the device again (`outcome`); the same
  value writes nothing.
- **INV-65b** (`statedos.go`; productid `ReadSystem`): a statement "<name> <version>" no row of network-os.json reads is a software line when the name is a system of the device's maker (the catalogue's product, else a name a list holds for the maker), for every maker by one rule; never a general-purpose system; a person's corrected OS is read by the same rule. A release of dotted numbers or an "R" release only: a number alone is a model's (`TestStatedSystemIsALine`, `productid TestReadSystem_*`).
- **INV-67** **The identity applier** (`applied.go`, `appliedgate.go`; migration 0016). What a source that reads a device's own texts
  says of its maker, model, OS and type (`AppliedSource`: `recog`, Recog's fingerprints; `ai`, the AI layer's reading of the same
  texts; inventory's own words, never an observation source, so `Record` refuses them, `TestSensorsCannotWriteAppliedSources`) is applied
  without a click where the **gate table** (`appliedGates`, per source, kind of text and field: never, suggestion, applied, or an OS only
  as an allow-listed catalogue line with its version) allows it. A source's field is switched on in the table only when it passes the
  bar: its precision on its own corpus and on the labelled real corpus, and no wrong value on the real devices it was checked on. **What
  applies** (`TestOnlyMeasuredFieldsApply`): the AI layer's maker and model (INV-68); Recog's maker and model from the SNMP description, its maker, model and type from an LLDP
  announcement and an mDNS record, its maker and model from a SIP name, and the maker of an SNMP object id's enterprise number; every
  other kind and field is a suggestion (the SNMP description's type, CDP, the UPnP description, web requests, the banners, DHCP), no OS
  applies yet (the AI's OS stays a suggestion). An OS never applies from a text other than the SNMP description, and the AI layer
  gives a type only from the profile of a device whose type is unknown (INV-68), never from a text the device says. **The Recog source** (`applied_recog.go`): per field, every fresh, allowed reading of the device that is not rejected must
  name one value (a maker by its brand or as the same company; any disagreement applies none of that field, `TestKindsDisagreeApplyNothing`),
  and one of them must come from a kind the table applies the field from; a model must pass the model gate (`recogModelOK`: at least 4
  characters with a letter and a digit, no version inside it, at most 3 words whose last is not a device word, no interface word, every
  word of a longer model with a capital or a digit, not a range the text calls a series; `TestModelGateV2`); a system vendor's maker is
  not applied when the device's description names generic PC hardware (i86pc, amd64, x86_64, Intel(R), Xeon, a VMware machine), nor an
  enterprise number's maker on such a device (`TestGenericHardwareGivesNoMaker`); the deny list's field form (`<fingerprint id> <field>`
  in `content/recog/deny.txt`) keeps a field of a fingerprint a suggestion (a JetDirect card's firmware code as the printer's model,
  `TestFieldDenyList`); a model or type heard on the network applies only next to the device's maker, which the card check reads
  (`TestHeardTextAppliesOnlyWithItsMaker`). Every path that changes a device's readings ends in `rederive`, which ends in `applyRecog`
  (new text, expiry, merge, split, a redaction pass, `RecogPass`, whose revision includes the gate table and these rules, so an upgrade
  reads the texts again once: `TestRecogPassFollowsTheGateTable`); the Recog switch (`PUT /inventory/recog`) off withdraws every
  Recog value (`WithdrawSource`), on applies them again from the kept readings (`TestRecogOffWithdrawsAndOnAppliesAgain`). **Re-derive
  hooks**: `OnReapply(src, fn)` registers, once per source while wiring, what a source does to derive its values again; it is called
  after the write committed, outside its transaction, with the device of an undone Not this and "" for every device (an admin's reset
  of the source's field, the source switched on, a demotion an undo lifted; `TestOnReapplyFiresAfterCommit`). Recog's own hook reads
  one device again in the request, so the answer and the next page show the value (`TestNotThisAndUndoApplyAtOnce`), and every device
  in the background, paged: one pass at a time (a request during a pass makes it run once more, `TestRecogPassesOneAtATime`), cut
  loose from the request and ended by the server's life (`EndWith`, `TestRecogPassEndsWithTheService`), a panic logged. An undo asks
  the next `RecogPass` to read every kept text again only when it lifted a demotion (`TestUndoAsksForAPassOnlyWhenItLifts`). **The announced firmware stays the device's**: Recog reading a phone's SIP name and CDP text and applying
  its maker and model leaves its OS line, version and everything matching reads unchanged
  (`TestAppliedIdentityLeavesTheAnnouncedFirmwareLine`). **Storage**: `inv_identity_applied` (one row per device, field and source: the value,
  its `value_key`, the evidence it rests on, an OS's catalogue line and version, certainty, when its text was heard and when it was
  applied), apart from the observations: `inv_asset` and `inv_observation` keep what the sources observed
  (`TestApplierTablesAndNoObservationRows`). **Who reads what**: every reader that matches, decides scan policy, a kind for behaviour
  or a response reads the folded, non-applied identity (`makerModel`, `readAnnounced`, `syncStatedOS`, `MatchInput`, `matchView`,
  `personsModel`, `detectedOS`, `packageLine`, `ScanPolicy`, `UPnPPolicy`, response's device events; an applied type changes neither
  careful nor regular scanning, `TestAppliedKindNeitherCarefulNorRegular`; the one thing it opens is the versions scan of a device of
  unknown type, INV-8); only the pages read the effective identity, by opt-in, through
  the one rank (`effectiveIdentity`, `appliedShown`): the device page (`DetailPage`: `applied`), the device list and its review cards
  (`DevicesPage`: `applied` per row, and `recog` among its sources), the search (`source:recog`, and its text matches an applied value
  the row shows) and the CSV export (maker and model as the row shows them; the type stays the device's own, which an import reads back
  as a person's; `not_confirmed` names each applied value), `TestAppliedIdentityOnEveryPage`; `Devices`, `Device` and `Detail`, which
  other modules read, never carry it; `TestNoMatchingReaderSeesApplied` (AST over the repository, reviewed lists) holds it. A field
  Recog applies is not offered again by a suggestion (`TestSuggestionLeavesOutWhatRecogApplies`). The
  **effective rank** (`effectiveIdentity`, `TestEffectiveRankTable`): an applied value shows only where no source states the field,
  Recog's above the AI layer's; for the maker above the card's IEEE maker (nmap's and the passive sensor's maker) unless the device's
  vouched announcement states that maker (INV-44, `vendorStated`), for the OS above
  nmap's fingerprint guess and a passive hint that states nothing, for the type above a network scan's type (a person > agent > SNMP >
  passive > applied > nmap, scan; INV-44); a person's value outranks every applied value (INV-41). The fold
  (`RecomputeAsset`) is unchanged. **Entry points**: `SetApplied(ctx, tx, o, assetID, src, vals) (bool, error)` makes what `src` says of
  the device exactly `vals` in the caller's transaction (set-replace; nil withdraws every value of `src`); `ApplyIdentity(ctx, assetID,
  src, vals) (ApplyResult, error)` is the same in a write of its own and returns `Changed` and `Dropped`, the evidence ids of values left
  out because their text is no longer the device's (a merge, a split, an expiry since the source read it; logged at debug), so a caller
  that caches readings learns which texts went stale. A value's evidence must still be the device's: a Recog value `<kind>:<fingerprint>`
  a reading of the device of that kind by that fingerprint, an AI value the SHA-256 of a text the device keeps
  (`TestApplyIdentityDropsForeignEvidence`). **Rules** (every source): a value applies when its field passes the gate for its source and
  kind of text, its text was heard within `SaysTTL`, it is not rejected and its source's field is not demoted; two texts that disagree on
  a field apply none; a reading whose maker contradicts the maker a person, the device's agent or its SNMP answer states applies nothing
  (`TestMakerContradictionAppliesNothing`), nor one whose maker is not the maker of the card confirmed at the device's address when that
  card names a whole device (`core/productid` `WholeDeviceCard`: a card of a module, contract or virtual card maker, a private card or
  none does not block; `TestCardCheckBlocksWholeDeviceMaker`, `TestModuleCardDoesNotBlock`). **Value keys**: `ValueKey(field, value)` is
  the one normalisation of a value for every source and every caller (a maker by its brand, `productid.MakerBrand`: "Brother
  Industries, Ltd." and "brother" are one; a model and a product line in lower-case letters and digits; a type by its id; an OS by its
  catalogue key, else its name without a trailing word that looks like a version, so "Windows 10" and "Windows 11" are two systems and
  "Junos 15.1R7" and "Junos 18.4R1" one, `TestOSKeyStripsOnlyAVersionShapedWord`), applied inside `SetApplied` whatever the caller
  passes, an OS line's product included (`TestAppliedOSLineKeyIsNormalised`; a product the catalogue does not know applies nothing),
  so a rejected value never comes back in another spelling (`TestValueKeyIsOneForEverySpelling`). `ApplyIdentity` and `SetApplied`
  report per field what became of each value (`ApplyResult.Fields`); a value that is no value is refused on its own and the field
  keeps what it had (`TestMalformedValueDoesNotWithdrawTheRest`). The **diff key** (field, value key, product, version) decides a
  change: a re-heard text, another certainty, fingerprint or spelling of the same value updates the row with no audit row and no
  announcement; a change writes one audit row per device (`inventory.identity_applied`, `inventory.identity_withdrawn` with the reason:
  no longer heard, a person said it is not this, merged, the source is a suggestion again, rule revision) and, when an OS line moved, one
  `inventory.asset.updated` with `match` (`TestDiffKeyWritesOnlyOnChange`). **A person's "Not this"**: `inv_identity_rejected`, per
  source and value key, never lapses; `RejectApplied(ctx, actor, assetID, field, valueKey, src)` records the value the person saw (a
  source that changed its value since keeps the new one, `TestRejectUsesTheSeenValue`) for `src` and every applying source ranked below
  it (`TestRejectStopsSourceAndBelow`) and withdraws it at once; `UndoRejectApplied` takes it back; both audited
  (`inventory.identity_rejected`, `inventory.identity_reject_undone`). `RejectedApplied(ctx, assetIDs)` gives a caller outside the
  inventory every rejected `{field, value_key, source}` of the devices in one read, so it never asks about or applies them again and
  never reads the table. The suggestions read and write the same rejection (INV-65): a dismissed suggestion writes it for Recog and
  below, and the older answers of `inv_recog_dismissed` are copied with the same keys (`copyDismissed`, idempotent, first step of every
  `identity-lapse` pass; `TestDismissalsCopiedWithKeys`); that table is still written for a rollback and goes in a later release.
  **People's answers demote a source's field**: `inv_identity_tally` keeps the values each source applied of a field in the last
  `identityWindowDays` (30) and whether a person rejected each. The values in the window are those and every value the source applies of
  the field now, however long ago it was first applied (a box past its first month is weighed by all it holds,
  `TestDemotionCountsWhatTheSourceHolds`). When at least `identityDemoteAt` (3) of them are rejected and those are at least
  `identitySharePct` (5) percent of the values in the window (3 of 3 on a small box; 3 of 500 does not, 25 of 500 does) the field of
  that source acts as a suggestion everywhere (`inv_recog_state` `applied:demoted:<source>:<field>` holds when and how many values were in
  the window then; its values withdrawn from every device, audit `inventory.identity_source_demoted`). Time alone does not lift it: the
  window of a demoted field ends when it was demoted. A second Not this of a rejected value writes nothing. An undone rejection that brings it under the bar lifts it (`inventory.identity_source_restored`; a rejection counts after a
  reset of the window and when it names an OS by its name, `TestRejectionsCountAfterAResetAndByName`), and an admin resets it (`POST
  /inventory/identity/gates/{source}/{field}/reset`, audit `inventory.identity_gate_reset`; Recog applies again at once); `GET
  /inventory/identity/gates` shows every source's field with its window, rejections, bar and state, and the Recog card on Settings ›
  Privacy lists a demoted field with Reset for an admin (`TestDemotionByShareOfThirtyDays`, `TestUndoLiftsADemotion`). A person's Not
  this of a value the page shows is `POST /inventory/devices/{id}/identity/{field}/not-this` (operator; its undo `…/not-this/undo`). The tally is not tied to the device: a device deleted later does not
  take back what people said. **Lapse**: the job `identity-lapse` (not housekeeping: it runs while the inventory is on) runs the rules
  again over every device that holds an applied value, a page of 200 at a time, and withdraws what no longer passes: a text counts as
  heard when it was last heard (`inv_says.last_seen`, `inv_recog.text_at`), not when the value was applied
  (`TestLapseJobWithdrawsEverySource`, `TestLapseReadsWhenTheTextWasLastHeard`). **A source's switch**: `inv_recog_state` key
  `applied:<source>` is `off` for a source switched off, checked inside the write of every value (`SetApplied`, `ApplyIdentity`) so a
  late answer or the next pass applies nothing; `WithdrawSource` sets it and withdraws every value of the source, paged, with one audit
  row and the count; `SetSourceOn` clears it (audit `inventory.identity_source_switched`; the source's re-derive hook runs for every device)
  (`TestWithdrawSourceLasts`). An undone rejection of Recog's value applies it again at once from the device's readings. The hook
  (`OnReapply`) is never called by a write that failed (`TestReapplyHookWakesTheAIPassAfterCommit`,
  `TestReapplyHookNotCalledWhenTheWriteFails`). **Moves**: a merge moves the
  applied values, rejections and counted values (a counted value both devices hold stays rejected if either was; a demotion the merge
  lifts or brings is audited) and runs the rules again over the kept device (`joinSays` → `moveApplied`,
  `TestJoinMovesAppliedAndRejected`, `TestMergeKeepsTheRejectedCount`, `TestMergeThatFoldsTwoRejectionsIsAudited`); a split moves none
  (each side's texts are read again).
  A deleted device takes its applied values and rejections. All three tables are exported (the export policy).
- **INV-68** **The AI's reading of what a device says** (`appliedai.go`; the source `ai` of INV-67; no migration). The job `ai-identity` (it runs while the inventory is on, every hour and after each `recog-pass`, never on a request) reads for the devices that are not ignored and not the box, keep a text of a kind the AI reads (every kept kind except `webua`, a family token of the system a person runs, and `sysobjid`) heard within `SaysTTL`, and whose effective identity (INV-67) has no maker or no model of a source ranked above the AI (a card's IEEE maker is none, unless the device's vouched announcement states it, INV-44: the AI's maker would never show above it; `TestAINothingCalledForAStatedDevice`). It asks the customer's AI once per distinct text, never per device (`TestAIReadOnceServesEveryDevice`), through the binary's `DeviceReader` (`SetDeviceReader`; `cmd/vedette/aidevices.go` over the ai module, ai INV-6f, and the feeds catalogue: the inventory imports neither): the texts the most devices keep first, at most 5 texts a call and 4 calls a pass, and only while the reader may ask (the AI module and its automatic reading on, a profile for explaining findings, the identification's share of today's automatic reads left; otherwise nothing is called and the kept readings still apply, `TestAIBudgetOffCallsNothing`). Every pass reports the calls its texts due need (`DeviceReader.ReportPending`, 5 texts a call, at most one pass's 4 calls), whether or not it may ask, and again after asking, the calls of the texts no call took (still pending only when the asking stopped because today's reads ran out, `ErrReadsUsedUp`; any other stop reports 0); nothing due, or the source or the AI's values off, reports 0, so the other automatic AI jobs leave those reads of the day to it (ai INV-6d, `TestAIReportsPendingCalls`). A text is asked once per input (`textPrint`: the values every device that keeps it said "Not this" of; an undone "Not this" is a new input), through the ai module's ledger of asked questions (ai INV-4c, kept in the database: a restart asks nothing again): the catalogue's candidates moving and a reading's age ask nothing, and a reading kept before the ledger is adopted at the first pass and tagged with its input (`KeptReading.Set`), so no later pass asks it again (`TestAIReadingFromBeforeTheLedgerIsNotAskedAgain`). A call a hook refused is asked again one text a call in the same pass, so only the refused text waits a day (`TestAIRefusedBatchRetriesOneByOne`); an answer out of format makes each text of the batch wait a day and be asked once more alone; any other failure waits as the ledger says. The run limit, the repeat limit and a question asked before are that call's alone: the pass goes on (`TestAIIdentityPass_ARefusedTextDoesNotStopThePass`); an AI that cannot run or a budget reached ends the pass's asking (`TestAIFailedCallWaitsADay`), and a text that today's redaction with the names of a device that keeps it would change is not sent (`redactAgain`). Its candidates are the catalogue products whose vendor the text names, without a product every device that keeps the text rejected as its system. **Apply**: every pass makes each device's `ai` values the union of the kept readings of the texts it keeps now (`SetApplied`, set-replace under every rule of INV-67), so one reading going withdraws only its own values (`TestAIUnionPerDeviceAndExpiry`): from a reading of high (certainty 0.9) or medium (0.7) confidence, the maker and the model, each only when the text holds it as one or more whole runs of its letters and digits side by side ("HP" is no part of "PHP", nor "R7000" of "R7000P"; the maker also as the chosen product's vendor; `TestAITextHoldsWholeRunsOnly`, `TestAIValueTheTextDoesNotHoldNeverApplies`), and the system only from an SNMP description whose reading chose a product of Vedette's catalogue and states its version as a whole word, as that catalogue line (`TestAIOSOnlyFromSysdescrWithACandidate`); the evidence is the text's hash, heard when the device last said it. A value a person rejected is never passed again, and a text whose every value every device that keeps it rejected is not asked again (`TestAIRejectedValueNeverPassedNorAskedAgain`). A text whose maker contradicts the maker a source states or the whole-device card confirmed at the device's address gives nothing, and only its own values are left out, so one network chip's Server line does not withdraw what another text gives (`TestAIContradictingTextDropsOnlyItsOwnValues`). A device the AI no longer reads for (a source states its maker and model now, it was ignored, its texts lapsed) has its `ai` values withdrawn. The source switched off, no AI layer, or the AI module or its automatic reading off withdraws every `ai` value and asks nothing; the kept readings stay, so switched on again they apply at the next pass without a call for a text already read for its input (`TestAISwitchOffWithdrawsAndOnRederives`). Every pass derives every device again from the kept readings, asking the AI only about texts that are due (an undone "Not this" of a system offers that product again, so its text is due), and a person's undone "Not this", an admin's reset of an `ai` field and the source switched on wake the pass at once through the source's re-apply hook (INV-67; the binary sends on a buffer of one, so wakes coalesce, and a wake that comes while the pass runs runs it once more; `TestAIUndoAndResetRederiveAtTheNextPass`, `TestReapplyHookWakesTheAIPassAfterCommit`, `TestAIPassWakesCoalesce`). With the box's own gate table the AI's maker and model apply from every kind of text it reads, as values Vedette has not confirmed (they passed the bar: a labelled corpus of 38 device texts and the real devices of a test network, no wrong maker or model after the checks of `IdentifyDevices`), demoted by people's "Not this" (INV-67); its OS stays a suggestion (`TestAIGatesApplyMakerAndModelNotTheOS`). Last, the reader forgets the readings of texts no device keeps.
  **The type of a device of unknown type** (`profile.go`): for every device whose kind is `unknown`, not the box and not ignored, the pass also has the AI read one **profile** the box writes itself, through the same call, ledger, budget and kept readings: its maker (or its card's maker, named as such), model, system and at most 20 open ports with the program each runs, at most 400 bytes, after the redaction of the kept texts with the device's names; never its address, card, name, a service's version, a page title or a certificate (`TestProfileText_HoldsNoNameAddressTitleOrCertificate`). Devices with the same profile share one reading. Only the type is taken from it, of high or medium confidence, as a value Vedette has not confirmed, with Not this and its undo like every applied value, and withdrawn as soon as a source states the type. A type that is not careful (`Settings.carefulType`: it acts as a kind fragile as shipped or on this box) applies only when none of the other types the reading names, and none the box's own rules guess (`devicetypes.Identify`), is a careful one, a single-board computer, phone or tablet aside, which are computers (`TestProfileType_OpensTheVersionsScanOnlyWhenNothingFragileFits`, `TestProfileType_TheRulesGuessIsAWarningToo`). Measured: 38 profiles of fragile, industrial and medical devices, none read as a type that is safe to scan, with a large and a small model. What it changes is in INV-8.
- **INV-69** (S-INV-1; sensor-passive INV-16; `merge.go` `keepGateway`, otherwise the type ranks of INV-44 and the care of INV-8 hold it): **the Windows
  hint types a device only where nothing else does, and never makes its scanning less careful than another type would.** The passive
  sensor types a device `pc` from Windows' own DHCP vendor class (exactly `MSFT 5.0`) or a Windows browse announcement, `server` when
  the announcement sets the NT Server, domain controller or backup domain controller bit, at confidence 0.2, below every other passive
  type (the lowest other is 0.3). So, whichever arrives first: a person's, the agent's, SNMP's or any other passive type wins (an mDNS
  printer or iot service, a WS-Discovery camera, an LLDP access point); a fragile type a scan guessed that the hint outranks still
  makes the device fragile (`sourceOrderKind`, INV-8); a person's type, fragile flag and "never" hold; its expiry follows INV-44
  (`lessCareful`). The one change it makes to scanning, on purpose: a device of unknown type that nothing else types becomes `pc` or
  `server` and, neither fragile nor unknown, gets the regular scan after its gentle one (`afterScope`). A gateway keeps its type: when
  the hint would win and any observation (a person's, the agent's, SNMP's, a scan's or a passive one) types the device as one that acts as a router or a firewall, that type wins (`keepGateway`; the hint
  is a passive `pc`/`server` at `observe.WindowsHintConfidence` or below), so a router passing on a Windows frame is never retyped.
  Known limits: a forged `MSFT 5.0` DHCP message or browse announcement from an unknown-type device's MAC lifts it to the regular scan
  (as a forged SSDP or LLDP type can); and on the device pages the hint, like every passive type, ranks above an applied (Recog or AI)
  type, so it can hide one there (display only: an applied type never reaches the fragile flag or the scan). An applied (Recog or AI) router type is not an observation, so it does not keep a gateway from the hint; and a Wi-Fi
  range extender in MAC-NAT mode repeats its clients' broadcasts with its own MAC and TTL 128, so it can be typed `pc` (the DHCP path
  is not affected). Never from a TTL, a
  User-Agent or the 0.4 OS hint. `TestWindowsHintNeverOverridesAFragileOrCarefulKind`, `TestWindowsHintKeepsAPersonsScanChoices`,
  `TestWindowsHintNeverRetypesAGateway`.
- **INV-70** (S-INV-1; sensor-active INV-47, INV-48; `askpolicy.go`, `upnppolicy.go`, `manual.go` `ChangeSources`, `join.go`; migration
  0018; decision of 19/12): **reading a device's firmware is basic and no scan: it is on by default, once a day, fragile or not, while
  network discovery is on; only an admin's per-device off, or network discovery turned off for the box, stops it.** The readers are the box's fixed list: `ipp` (a printer's IPP attributes, sensor-active INV-48) and
  `upnp` (the description its root device announced, INV-47). `inv_asset.ask_source` is `off` (an admin turned it off), `on` or NULL
  (both read; `on` is a row stored before this rule and means the default); only `PUT /inventory/devices/{id}/sources` `ask` (admin,
  one audit row "asking the device: on|off|default") writes it; the box is 409 `box_device`. `AskPolicy(id, reader)` decides, in
  order: every refusal of `ScopeOf` but outside the networks (box or decoy, ignored, no or a non-local address, excluded, network scan turned off,
  address in doubt, agent address; a device added by hand is read too, its card binding the address); network discovery off for the
  box (`scanning_off`: `active.enabled` false, the switch "Network discovery" under Scans, Advanced; the box then sends devices no
  frame of its own, every reader); no card (`no_card`: the worker
  sends nothing unless the ARP table gives the address to that card), except a device added by hand: it is read with no card in the
  decision, the worker takes the card the kernel's ARP table gives its address (after the connect's own ARP resolve, no other probe;
  an address off the box's own networks is not sent to, its row says `not_on_link`) and, once it answered, `LearnCard` makes that card
  its own (only while it has none, is at that address, has no agent, no other device has the card as its own or as one of its interfaces, and the device keeps it once recomputed: else `ErrCardRefused` and
  nothing of the answer is kept; an observation `mac` of source `ask`, one audit row `inventory.bind_mac`), so from then on its card
  binds the address like any device's (`TestHandAddedPrinterLearnsItsCard`; `HandDeviceAt` finds it for a UPnP announcement); `regular_scan = never` (`never`, a person's explicit word); the
  switch off (`ask_off`, every reader; `TestFirmwareReadDefaultAndOffWins`); then the IPP read for a kind that acts as a printer
  (`not_printer` otherwise) and the UPnP read while suggestions are on (`suggestions_off`: nothing would read it), whether the device is
  fragile or its kind still unknown (`TestFirmwareReadIsOnByDefault`). It changes no scan policy (`ScanPolicy`, `VulnScanPolicy`,
  `SNMPPolicy`, the first gentle scan): the fragile rule holds for every scan. `AskCandidates("ipp")` is every device of a printer
  kind whose switch is not off, with an address and a card (or added by hand, MAC ""), not the box and not ignored (at most 4096;
  `TestAskCandidatesEveryPrinterByDefault`). A join keeps `off` from either row. A device's answer is source `ask` (`observe.Ask`): it
  names the device asked (`AssetHint.Device`, never an address or a card), states only its maker, model and OS (never a kind, never a
  service), and records no first contact (`inv_source`); `TestAskObservationsAreBounded`. The Sources card gives every device but the
  box a fourth row `ask` ("Firmware read", `askRow`), so every device the box reads by default has the admin's switch to turn it off
  (and back to the default), decided by the same `AskPolicy` the round reads (a printer: reader `ipp`; any other device: `upnp`):
  `listener_off` before the switch (the network listener's switch governs every read), `off`, `not_asked` with `why` (the policy's
  reason, `scanning_off` included), then for a printer what sensor-active says (`Config.AskOf`: `waiting`, `working` with the
  firmware as the printer wrote it (`said`), `no_version`, `not_on_link`, `not_answering`; with its last read and `next_at`, when the
  daily read goes again: a day after the last question, later while a failure backs off or the hour is full; none when no time can be
  promised) and for another device whether its UPnP
  description was read (`upnp_only`, `upnp_read` with the last time); `TestAskRowSaysWhyItIsNotAsked`,
  `TestFirmwareReadRowForEveryDevice`. The device page's check card says where it stands, links to the switch that stops it (an
  admin's off, the network listener, network discovery) and offers nothing else to click.
- **INV-72** (S-INV-1; sensor-passive INV-16; `relayedname.go`): **a computer's name a switch or router passed on is not the relay's
  name.** Before the passive sensor refused relayed browse announcements, a switch or router that relays a PC's UDP 138 under its own
  MAC got the PC's NetBIOS name and "Microsoft Windows" (passive, `observe.BrowseConfidence`), so two devices showed one name and the
  fixes of the switch read "on" the PC's name. A sensor's write of a browse name (`Record`, once its write committed) checks that name
  at once, at most once a minute per name (`checkRelayedNames`, `relayCheckEvery`; a check that failed takes no slot; the read uses
  `inv_observation_name_ix`), so the switch loses it when the PC announces; the job `passive-kind-prune`
  (at start and every 6 hours, while the sensor listens) sweeps every name. Either deletes such a copy only on a device that states,
  through a source of its own, that it is a network device that passes frames on (`relayEvidence`: a type of `relayKinds`, a switch,
  router, modem, SD-WAN box, firewall or access point, from a person, SNMP or its own announcement such as LLDP, CDP or MNDP
  capabilities, above the Windows type hint; never an OS, never a scan's guess), so two PCs cloned with one name, a laptop's dock and
  Wi-Fi cards used in turn, a PC or a NAS replaced under its old name, a NAS with a port unplugged and a Linux Samba server with an
  idle second card keep their names whatever the timing. On such a device it deletes a browse name that another device holds too, when that other device was heard announcing it
  `relayQuiet` (1 hour) or more after this one last was (the computer goes on announcing every 12 minutes; the relay no longer gets
  copies), or when the same frame wrote both (the same instant to the millisecond) and the other device had the name first; with it go
  this device's passive OS and type the same announcement wrote (the same instant, at that confidence or below). It then folds the
  device again, with an audit row `inventory.relayed_name_dropped` when its name changed and `inventory.asset.updated`. A person's name
  (source manual) and every other source are never touched; two cards of one computer that both still announce keep the name; a
  device whose scanning the change would make less careful keeps its rows (INV-8, `lessCareful`). `TestRelayedBrowseNameLeavesTheRelay`,
  `TestRelayedBrowseNameGoesWhenTheComputerAnnounces`.
- **INV-71** (S-INV-1; findings INV-4c; `askedos.go`, `statedos.go`, `merge.go`, `wiring.go`): **the firmware a device states in answer to
  the box's question is a stated line of its own source, below its SNMP answer.** Ranks are four times the source's, with the
  device's own statements in between: manual 20 > agent 16 > snmp 12 > **ask 11** > an LLDP-stated OS 10 > nmap, scan 8 > passive 4 >
  a scan's type 3 (`TestRankOrder`), so a printer's maker and model from its answer outrank its Wi-Fi module's card and its mDNS text.
  `readAsked` reads every `os` observation of source `ask` as the device's own firmware of its record's maker and model
  (`productid.DeriveStatement` only: never a row of network-os.json, `TestAskNeverReadsNetworkOSRows`), with no card check (the box asked
  the device at its own address after checking its card), and keeps for each product the lowest version stated within `askSpan` (15
  days) of the newest answer: a forged or odd higher version closes nothing while the real one was stated (`TestAskForgedHigherClosesNothing`),
  a real upgrade counts once the older version has not been stated for 15 days (`TestAskLowestInWindow`), a forged lower version opens
  findings. `syncStatedOS` takes a person's OS, else the SNMP answer, else the asked firmware, else the announcements, in that fixed order
  (`TestOrderSNMPBeforeAsk`, `TestOrderAskBeforeAnnounced`); the line's reading has source `ask`. `MatchDevice.AskedOS` gives it to
  findings (in `deviceView`, so a new answer matches the device again); `SNMPOS` and `SNMPModel` never hold it, so nothing that trusts
  the SNMP answer reads it. `TestAskOSLineWithoutCard`.
- **INV-53** A merge, split or delete, and a second installation given its own line (`LineSplit`, INV-54), calls every
  `core/lifecycle` participant inside inventory's write transaction, so every module's
  rows change with the device or none do. A merge folds colliding rows instead of dropping them. A split names every software line of
  the device that stays whose readings went to the device split off (`lifecycle.Split.Software`, with whether
  the device that stays still has that software); a line that moves whole keeps its id and is named mapped to itself, gone. It also
  names the device split off as Devices shows it and its main address (`IntoName`, `IntoIP`), which a participant cannot read through
  the inventory's ordinary reads inside the write.

**Software lines**
- **INV-54** One `inv_software` row per installed software line: unique on (device, `product_key`, `line`, `install`); the id never
  changes (a version move is an update with a `version_changed` event). A line is one installation of its product and train
  (`install`, `installOf` in `installs.go`, from what an agent's reading stores: `distro` for the distribution's own package,
  `repo:<host>` / `vendor:<name>` / `vendor` for a vendor's, `upstream` for a program outside any package, `package:<source
  package>` for an agent's package whose builder is not stated (osquery reads no apt archive: a package manager installs one version
  of one package name at a time, so two source packages are two installations; source packages of one product and train at one
  version are one, the smallest key, as are, in an agent's list, a binary whose source is not kept beside the one package of its
  product and train; a source package whose builder another reading of the device states is that builder's installation, whatever
  release each read: the box's own list reads the apt archive and osquery on the box does not, and the two are one line
  (`settleKeys`, `builderLine`, `freeFor`); a line's builder key is kept when the build's builder stops being stated), '' when not
  known: a sensor, a scan, a person's entry). Two builds of one product and train on one
  device are two lines, each with its readings, findings, history and fix; no build hides as a reading of another build's line. One
  rule chooses the line of every lookup by device, product and train (`lineOf`, `pickLine`). In an agent's list a build keeps its
  line by what it is, not by its release: an item goes first to the line where the same source's stored reading of the same build
  sits (`buildKey`: the package or program the item names, its source package, packaged flag and instance; a package manager installs
  one version of one package name at a time), whatever its installation, while no item of another installation of the same list took
  that line. Otherwise: the line of the reading's installation; a reading of none known joins the line at its release, else the oldest
  present one, and in an agent's list only a line no item of another installation took (else a line of no installation, else a new
  one: two items of one list are two installations), placed before a newcomer of a known installation, which so gets a line of its
  own; a known one claims a free line (no other item of the same list on it, no reading of another known installation the write
  keeps), so a single build whose key changes keeps its line; else a new line (history `split` when the build was read on another
  line before). Only an agent's reading claims or makes an installation: a person's entry on another train joins that installation's
  line when there is one, else is a reading of none known. Lines stored before with two installations on one line (the second a
  reading with its release as instance) are told apart over the stored readings and their `pkg_meta` (`splitInstalls`): at start
  (`ReidentifyLines` runs it first, idempotent) and, before an agent's list lands, for the lines that list's source reads, so a list
  that comes before the start pass lands on split lines. The line's installation, else the effective reading's, keeps the id; each
  other installation moves with its readings and what they keep to its own line (a line of no installation whose readings are of one
  another line already is goes into it), and `lifecycle.LineSplit` names the readings that moved and those left (findings moves the
  findings of the moved build, keeping their ids). A merge folds a line only into the other device's line of the same installation,
  or of none known (one target at most). Known limit: two agents on one device that name one build by two keys (`repo:<host>` and
  `vendor:<name>`) give it two lines, each with its findings. A vendor's build at the same upstream version as the distribution's under another package name is one item of the agent
  (agent-intake joins the same product and version) and so one line.
  The selfchecks `inventory.one_line_per_installation` and `inventory.line_is_one_installation` hold it.
  `TestInstalls_*` (`installs_internal_test.go`), `cmd/vedette/installsplit_test.go`. Readings per source are `inv_software_reading`; history is the
  append-only `inv_software_event`. Removal is a state; a removed line is deleted after 400 days. Of a product whose trains install
  side by side, a reading without a release and a train are one line (`lineOf`, and `joinTrains` for lines stored apart before):
  a reading without a release joins the device's line of a train of the product, and the first train read of a line that holds
  only readings without a release becomes its train in place (id kept).
- **INV-52** The effective reading is written only by `Resolve` (`resolve.go`), in every write path: a person's entry holds until
  a reading first seen after it, or an agent's report after it, reads a newer release (history `entry_lapsed`, audit
  `inventory.software_correction_lapsed`, and the person is told once on the line, INV-73); a source that reads another release after the entry that is not newer leaves it, said
  once per source and release (history `entry_kept`, audit `inventory.software_correction_kept`); otherwise the strongest source,
  newest release among equals. A person's entry without a version names the product, never its release: when a source (not nmap's
  guess) reads a release of the line, that source's release is the line's value under the person's name for it, the entry stays
  a reading (the line stays the person's, `personsLine`), and nothing asks the person for a version the device states. A version is stored as its product's version scheme writes it (`statedRelease`: ESXi "8.0 U3" is "8.0.3" with its
  build in the name, DSM "7.2.1-69057 Update 5" is "7.2.1-69057-5", Debian's "X+reallyY" is Y), and a version with a token beside
  the release as that release (`releaseOf`, `core/versionscheme` `Reported`: a word before it "zx 5.4.2", a tag's "v2.3.1", a build
  in parentheses "4.2.9 (31207)"; a qualifying word such as "beta" or a rest that is not a release is kept as given); an agent's program no
  catalogue names takes the release its name states when the version beside it is empty, a placeholder or that release written another way
  (`core/versionscheme` `Named`), but not a web site a browser installed as an app: the release in a page's title is its server's
  (`TestIdentify_ASitesTitleGivesNoRelease`); its train is the release's, and the source's text stays in the reading's item. The selfcheck
  `inventory.line_value_is_the_resolvers` recomputes `Resolve` on every line, and `inventory.line_is_the_train_of_its_readings` checks
  that every reading's release is of its line's train (`selfcheck.go`).
- **INV-73** (S-INV-2; `replaced.go`, `inv_replaced`) **A person whose value a newer reading replaced is told once, where they look.**
  The lapse of a person's version of a line (INV-52) or of their OS of the device (INV-41: `lapseOS`, and `endOSCorrection` for the
  line of a stated OS) writes one `inv_replaced` row in its own transaction: what the person gave, who and when, the newer release
  and the class of the source that reads it. Nothing else writes one: a source that reads the line again after the lapse, a line no
  person gave a value, an entry a reading that is not newer keeps (`entry_kept`) never make a note. The device page shows the newest
  note of each line on that line (`SoftwareLine.replaced`) and of the OS at the OS (`os_replaced`; a stated OS's line is told at the
  OS only, never twice) for 30 days after the lapse: "Your version 7.2.5 (set by …, 2 Dec) was replaced on 18 Dec: the agent reports
  7.2.7", with Set a version and a hide button. A hidden note never shows again (`POST /inventory/devices/{id}/replaced/{rid}/dismiss`,
  audit `inventory.replaced_note_dismissed`, a second hide writes nothing); a person's new value on the line (an entry, a "not
  installed" mark, `settleLine`) or a new or cleared OS (`setOSTx`, Use detected of the OS) ends the open notes there (`dismissed_at` without `dismissed_by`); a later
  lapse of that new value is a new note. No notice or e-mail is sent for it; the next daily summary counts it once in one line
  (`ReplacedSince`, notify INV-33; not a note of an ignored device or of a line no longer shown). The job `agent-software-prune`
  deletes the notes 32 days after their lapse (30 on the page, 2 a late summary may count), with who entered and hid them, and the
  notes of a line that no longer exists (`pruneReplaced`). A person's OS that lapses on a network device keeps the line of the OS it
  states (`lapseOS`, `endOSCorrection`), so the findings of that line say why; a split leaves an OS note with the device. The matcher's input carries the note of a line on its
  effective reading (`MatchSoftware.Replaced`, hidden notes too, not one a new value ended), so the findings history of a finding the
  first match after the lapse opens or closes says why (findings INV-6d). The rows move with the device on a merge and with the line on
  a fold or split, and go with the device. `TestINV73_OneNotePerLapse`, `TestINV73_ASourceOnlyChangeHasNoNote`,
  `TestINV73_DismissedStaysGone`, `TestINV73_ASecondLapseAfterReEntryIsANewNote`, `TestINV73_ReplacedOSIsSaidAtTheOS`,
  `TestINV73_AStatedOSIsToldOnceAtTheOS`, `TestINV73_ReplacedSinceCountsEachLapseInItsSpan`, `TestINV73_ASNMPStatedOSLapseReachesTheLine`,
  `TestINV73_NotesArePrunedAndIgnoredDevicesNotCounted`.
- **INV-58** A line's product and train are what the product catalogue of the running build says of what its sources sent. Each
  reading keeps the item its source sent (`inv_software_reading.item_*`); when a start finds another catalogue revision than the
  one the lines were identified under (`inv_catalogue_pass`), the job `catalogue-reidentify` identifies every reading again in the
  background and moves it through the write path (`reidentify.go`): a line whose readings all moved is renamed in place (its id
  stays), every touched line is settled, and each changed device gets `inventory.software.changed` (findings matches the whole
  device on it). A reading that keeps no item follows its line. The pass also reads again the OS or firmware every device states
  (its SNMP answer, its announcements, a person's OS: `syncStatedOS`), as the write path would read it now, so a statement an earlier
  build stored without a line gets one without waiting for the device to speak again. The pass is resumable and changes nothing when
  nothing moved. An administrator's "Rematch now" (findings' `RequestRematch`) runs the same pass forced (`ReidentifyAll`): every device
  is walked from the first whatever revision is stored, each written in its own transaction only when something of it moves, the
  daily job and the forced pass never walk at once, and the pass is audited `inventory.software_identified_again` by that person with
  the counts. `TestReidentifyAll_EveryDeviceIsIdentifiedAgainOnTheSameCatalogue`, `TestReidentifyAll_AStatedOSWithoutALineGetsItsLine`.
- **INV-50** `SoftwareLine` is the one read model of a device's software: the device page reads it, and other modules get it
  through `cmd/vedette/wiring.go`, never from the readings.
- **INV-24** Agent readings (osquery, Wazuh) not reported again for 30 days are deleted (the job counts only while inventory and
  agent-intake are on).
- **INV-28** `inv_source` records when each source first reported (the "still learning" window). An agent's packaged row keeps the
  full package version and source package for distribution matching (`fullVersion`: Debian's, Alpine's, or rpm's
  `epoch:version-release` with its binary package name, whose case rpm keeps; `TestPackagedRpmRowKeepsFullVersionAndBinaryName`). An agent's reading (osquery, Wazuh, the box) also keeps who built
  the package (`inv_software_reading.pkg_meta`, `pkgmeta.go`: `core/observe.PkgMeta` cleaned at the boundary by `PkgMeta.Clean`: origin
  `distribution`/`vendor`/`upstream` (the last only on agent-intake's Kernel row of an apk or pacman list: the upstream release the
  machine runs, read from uname -r), archive label, repo host, maintainer domain, rpm vendor, homepage host; never a name or an e-mail address;
  NULL when none). It moves with the reading (`itemEvidence`), is cleared by a list without it, is never stored for a sensor, and
  stays on the box (PRIVACY.md "Who built each package"). The matcher's input carries its origin (`MatchSoftware.PkgOrigin`:
  `distribution`, `vendor`, `upstream` or "" when not known) and the metadata as kept (`MatchSoftware.Meta`, cleaned again when read).
  A source's list that changes anything findings reads of a reading is a change of the device's software, as a new release is
  (`inventory.software.changed` and the device matched again): `readView` holds those fields (display, versions, source package, CPE,
  packaged, who set it, the whole pkg_meta; never the confidence, which a scan's score moves and no verdict reads), and ReplaceSoftware compares each
  reading's view before and after; the same release with another builder alone matches the device again (findings judges a
  distribution's build by its data and a third party's by its upstream ranges). `TestReadViewCoversTheMatchInput` fails when a
  MatchSoftware field is placed nowhere. `TestReadingKeepsWhoBuiltThePackage`, `TestMatchInputCarriesWhoBuiltThePackage`,
  `TestContract_AnotherBuilderOfTheSameReleaseMatchesTheDeviceAgain`.
- **INV-61** **An rpm's source package is a fact of the line.** `pkg_meta` keeps an agent reading's `source_package` (the source rpm the
  package was built from, agent-intake INV-32; INV-28's rules: cleaned at the boundary by `PkgMeta.Clean` to a package name, moves with
  the reading, cleared by a list without it, stays on the box). The matcher's input carries, on each packaged row of an agent's
  reading, the name the line's agent readings at the same package version state (`lineSourcePackage`), so a line two agents read
  (osquery states it, Wazuh does not) keeps it whichever reading is the effective one; none when none states one or two state different
  ones. The first list that carries it keeps every line and installation and writes no software event of a release; it matches the
  device again (INV-28). `TestReadingKeepsWhoBuiltThePackage`, `TestMatchInputKeepsTheSourcePackageOfTheLine`,
  `TestAListWithTheSourcePackageKeepsItsLines`. A deb reading's `source_version` (the source package's version when it differs from
  the binary's) is kept and carried the same way, among the readings of the same package version and source package
  (`lineSourceVersion`; `TestMatchInputKeepsTheSourceVersionOfTheLine`).
  **Parts of a release.** `pkg_meta` also keeps an agent reading's `parts` (`core/observe.PkgMeta.Parts`: the parts of the product the
  same list shows installed at the version, for .NET `desktop`, `runtime`, `sdk`; agent-intake INV-27). The parts of a line's release
  are the union over its agent readings of that version (`lineParts`): each agent sees its own list, so a part one of them does not
  name may still be there. A list that changes only the parts of a reading changes what findings reads of it:
  `inventory.software.changed`, and the device is matched again. A reading with no parts (stored before the field, a person's entry, a
  sensor) says nothing about them. `TestPackageParts_AChangeIsMatchedAgain`, `TestPackageParts_Stored`, `TestClean_Parts`.
- **INV-41** A person corrects what a device runs (OS, a software's version); the correction drives matching until cleared or
  lapsed (INV-52). A person's value outranks every applied identity (INV-67), and a person's "Not this" of an applied value holds for
  the source they saw and every source ranked below it and never lapses. A person can mark a line not installed; it holds until a reading first seen after the mark. A person's OS lapses
  (`lapseOS`, history `inventory.os_correction_lapsed`) when the device's agent or its SNMP reads a newer release of the same line,
  ordered by the product's own scheme and not by the first number in the text (`osNewer`): when a `network-os.json` row reads both
  texts as one product, that row's scheme; else the line's order in `core/versionscheme` (`OSLine`: PAN-OS with its hotfix `-hN`, DSM
  with its update, NetScaler with its build, TP-Link switch firmware); else the first run of digits of a text with a name before it.
  A pair no order reads leaves the person's OS (a row whose scheme cannot order the pair, such as old Cisco IOS, falls through to the first-number rule as before), and INV-47 shows any difference. One product name per line across the readers that
  write an OS (the SNMP vendor objects, a suggestion a person confirmed): `OSLineNames` lists each line's names
  (`TestVendorObjectLapsesAPersonsOlderOS`, `TestVendorObjectKeepsAPersonsOSAgainstWhatItCannotOrder`, `TestOSLineNamesAreOneProductPerLine`).
- **INV-60** A person's answer about the system one software line runs on (findings' platform questions: `PATCH …/software/{sid}
  {platform: {is} | {not}}`, `platformsaid.go`) is a correction of the line, never of the device: the device's OS and every other
  line stay as their sources say. `is` (the system it runs on) replaces what was said before; `not` (the systems it does not run on,
  the answer "Another system") is added to the ones said before; `{}` clears it. It is sent alone (400 `bad_edit` with another field
  or on a line marked not installed; 400 `bad_platform`). Each change writes one history row (`platform_set`, `platform_cleared`) and
  one audit row (`inventory.software_platform`) and matches the device again. The answer is given against the line's evidence
  (`lineBasis`: each source that reads it, the TCP ports a network scan read it on (a reading of one port, instance `port-N`, by its
  own port), and the systems the device's own OS sources name: a person's OS, its agent's, its SNMP answer, by system through
  `core/platformid`, never by release or edition, never a passive source's guess; never the line's version). `MatchInput` gives it (`MatchSoftware.Platform`) only while that evidence holds (`basisHolds`). When it
  moves (the same product on another port, another source, the device stating another system) the answer is set aside, never deleted:
  one history row (`platform_set_aside`, naming the new evidence), findings asks again; it holds again, with one history row
  (`platform_holds`), when the evidence comes back. A transitional basis sets nothing aside and stops nothing holding: a whole scan's
  reading that names no port yet (it keeps the ports it had, one reading for one reading; a reading of one port is compared exactly),
  a line with no reading left. An answer given on a transitional basis adds to what was said before and keeps its evidence. Every write that moves the evidence calls the check (`lapsePlatforms`):
  `settleLine`, `ReplaceServices`/`AddServices`, `Record` (the device's OS observations), `PatchDevice` (a person's OS).
  `MatchSoftware.Ports` are the TCP ports a network scan's reading was read on (its `port-N` instance, else the open ports of the same
  source and address naming its product with its version, or its product alone): the service a finding of the line is about.
  The device page shows the answer on its line (`SoftwareLine.platform`: what was said, the systems named in words, who and when, and
  the evidence it was set aside at while it is): never on a line marked not installed. An edit that changed the answer returns the
  answer the line held before (`previous`, system ids; null for none; absent when that answer was set aside, which no edit puts back
  as it was), and `replace` sets exactly the answer sent: an Undo puts back what the line held, never clearing another question's
  "Another system" (`EditPlatform`, `PlatformWas`). `TestPlatformSaid_*`, `TestSoftwareLines_ShowAPersonsAnswerAboutTheLinesSystem`,
  `TestEditPlatform_UndoPutsBackTheAnswerBefore`.
- **INV-41b** A line a person typed and then removed (`RemoveSoftware`, no source of its own) reaches findings as their word that it is not installed (`MatchDevice.NotInstalled`, `takenBack`): its findings close as theirs and no update is credited. A line a source stopped reporting is not one of them. `cmd/vedette` `TestVersionEntryMatrix`.
- **INV-41a** What a person gives a line is a claim checked against the line's evidence (`Edit`, `checkClaim`), never trusted or
  dropped silently: a package release only on a distribution package (`packageLine`: the device's OS names a Linux distribution, or a
  source read the line from a package database or with a package release; or the text is itself a distribution's release,
  `pkgrel.Release`), else 400 `not_a_package` (firmware such as Junos OS has one release string); a version the device itself states
  as another release (its agent, its SNMP answer, the OS it states over LLDP; `pkgrel.Same` false) is refused once with that evidence
  (409 `contradicts_device`) and kept only with `confirm`; clearing the version of a line a source reads a release of is refused
  with that reading, who read it and when (409 `version_read`, `checkClear`: an entry without a version never hides it, INV-52); an edit that changes nothing writes nothing (no reading re-stamped, no
  event, no audit row, no rematch) and answers `changed: false`. Every version a person gives has its author, also when the device is
  added by hand or imported (`createManual`, `set_by`). `SoftwareLine.package_line` tells the dialog which value to ask. A history row
  never reads "X → X": a package release equal to the version is not a version change (`settleLine`). The job `entry-cleanup`
  (`CleanStoredClaims`) brings entries stored before these rules to them once: a stray package release on a line that is no package
  is dropped, an entry with no author gets `UnknownAuthor` ("unknown (entered before this release)"); one audit row
  `inventory.entry_cleaned` per entry, the device matched again. `TestEdit_ClaimsAreCheckedAgainstTheLine`,
  `TestCleanStoredClaims_DropsStrayPackageReleasesAndNamesLostAuthors`, `cmd/vedette/versionentry_matrix_test.go`.
- **INV-42** nmap's OS guess is stored and shown but never matched, and is used only when nothing better names the OS.
- **INV-42n** The Windows build a scan reads from a device's NTLM answer (instance `ntlm`, `observe.InstanceNTLM`, sensor-active
  INV-14: "10.0.<build>" without the monthly update revision) is no guess: it is matched, keyed `microsoft|windows`, on the line an
  agent's full build of the same machine lands on (`TestNTLMReadingJoinsTheAgentsWindowsLine`), and findings reads it as "patch level
  unknown" (findings INV-15w). Resolve rule 4a: beside an agent's reading or a person's entry with a version it never feeds matching
  (the full build decides; a stale build after an upgrade adds nothing), `TestResolve_Rules` ("rule 4a" cases).
- **INV-42a** A scan's reading of what a device states about its own firmware carries the stated mark (instance `stated`,
  `observe.StatedInstance`, sensor-active INV-25); `MatchInput` gives it as `MatchSoftware.SelfStated`, which findings trusts as the
  device's word (findings INV-4g), for every maker and whatever the stored name reads like. A guess never carries it: an item that is a
  guess is stored as nmap's guess (`os_guess`) even when its writer gives it the mark (`readingsOfList`). Migration 0017 brought the
  stored readings to this rule: an earlier scan's unmarked statement (an iLO's or an ESXi host's, with its CPE) got the mark, the older of
  an unmarked and a marked reading of one line and address went, and a marked ESXi statement without a CPE (a build the table did not
  list) became nmap's guess; the source's own instance (`item_instance`) moved with each. `TestMatchInput_AGuessIsNeverSelfStated`,
  `TestMigration0017MarksTheStatementsAndDemotesTheGuesses`.
- **INV-44** What a device states about itself ranks above a network scan's guess, field by field, whatever the confidences. Type:
  a person > agent > SNMP > the device's own statement (every passive type: LLDP capabilities, an mDNS service, an SSDP/UPnP or
  WS-Discovery device type, a maker's discovery answer, and lowest a Windows DHCP client or browse announcement, INV-69) > a network
  scan's type (nmap's fingerprint class, its OS-family and NTLM
  hints, the port rule), confidence ordering only within a tier (`obs.rank`, `TestKindStatementOutranksScanGuess`). A passive type
  counts while it was heard within `PassiveKindTTL` (30 days, the `SaysTTL` of the texts; each announcement moves its `seen_at`
  forward): the job `passive-kind-prune` (every 6 hours, not housekeeping: it deletes by the device's silence, and nothing is heard
  while the inventory is off) deletes one not heard for longer and folds the device again, so its type falls back to the next source,
  or to unknown; an audit row `inventory.kind_expired` when the type changed, `inventory.asset.updated` when anything did
  (`PrunePassiveKinds`, `TestPassiveKindExpires`). Expiry never scans a device less carefully (INV-8), by three levels, fragile >
  unknown > neither, as sensor-active scans them (`lessCareful`: fragile before and not after, fragile or unknown before and neither
  after, or held back after its gentle scan before and lifted by a regular-scan setting after): such a device keeps the expired row
  and its type. So a device falls to unknown only when it was not fragile, and an announced fragile type (a camera, a printer)
  expires only when what takes over is fragile too or a person marked the device fragile; otherwise it stays the device's type,
  shown and scanned as such, until a person changes it. Silence counts only while the passive sensor listens:
  a pass with the sensor-passive module off, or with no passive observation in the last 24 hours, deletes nothing
  (`TestPassiveKindExpiryWaitsForTheSensor`). OS: a person >
  agent > SNMP > announcement on the vendor's card (its own LLDP, CDP or MNDP announcement) > nmap's fingerprint > other passive
  hints. On the pages only, an applied identity (INV-67) shows between a stated value and a scan's guess, and a maker above a card's
  IEEE maker; matching reads this order unchanged. The maker an OS statement the card vouches for names (its row's maker) is stated by
  the device as that OS and the model of its frame are (`vendorStated`, basis stated): a maker only a card gave keeps its words and
  reads "Announced by the device (LLDP)", no observed maker takes the statement's, and an applied maker does not show above it
  (`TestVendorStated`, `TestEffectiveRankTable`, `TestStatedOSOutranksTheScanGuess`). The card is
  the one confirmed at its address (INV-64), checked against the row's `card_ouis` of `content/catalog/network-os.json` by the one
  check findings reads too (`core/productid` `Statement.OnCard`). Which announcement counts for matching (`announcedOS`, the one
  reading of `MatchInput.StatedOS` and of the "os" software lines): an announcement can only add what is checked, never take away a
  line, a version or a CVE another announcement supports, since a forged frame cannot be told from a real one. Only a value a
  network-os row reads and orders, on that row's card, counts; the window is the values announced within 24 hours of the newest (or
  of the newest refusal below). Every OS with a value in the window (`Statement.Group`: the row, for Junos its train) is an entry and
  a line of its own (`syncStatedOS`; two on one line are two instances, `statedInstance`), at the lowest version of it in the window:
  a forged other OS adds a line, a forged newer version closes nothing, a real upgrade counts once the older version has not been
  announced for 24 hours, a forged older version opens findings. One invariant keeps this through every path: the floors
  (`inv_os_floor`, `keepFloors`) are the device's last checked set of announced OSes, written at every sync from announcements only
  (never from a line, and whatever wins the line: a person's OS, SNMP, an agent), and the entries and lines are their projection.
  Unguarded, an OS whose card counts is the lowest of its window and of its floor while the floor's own time is in the window (a
  flood of new values prunes the row a floor came from, the newest 32 of each device, never the floor), and goes when both left it.
  Guarded, while the passive sensor refused an OS value of the device in the window (`inv_asset.os_refused_at`, `observe.Refused`,
  only moved forward: its real value may be among those dropped), an OS with a floor is the lower of its floor and its window's
  lowest and never goes, and an OS with no floor (first seen while guarded) makes no line (the device then asks what it runs, nothing
  to check). An OS whose card does not count now (the confirmed card is gone, or it is the device's but not that OS vendor's) is its
  floor, frozen, not aged, until the card counts again or the device goes. A join keeps the later refusal and the lower floor of each
  OS (`joinFloors`); a split gives the device split off the floors of the OSes its own card vouches for, and the refusal with them
  (`copyFloors`); deleting the device deletes them; re-identifying the lines leaves them alone. No announcement rules other systems
  out (findings `networkStated` reads SNMP and a person only). The window follows the device's own announcements, not the clock. SNMP
  is not part of `StatedOS` (its answer is `SNMPOS` and wins). A refusal mark never makes a device. `TestAnnouncedOS_*`.
  The same rules hold for the firmware of a device no network-os row reads ("Grandstream GXP1610 firmware 1.0.4.152", "Hikvision firmware
  V5.5.83 build 190221"): `core/productid` `ReadStatementFor` reads the statement for the maker the device's record gives
  (`inv_asset.vendor`) when the record has a model at all (a device with none keeps its "nothing to check" question), and the row a
  network-os row would read wins. The product is the maker's firmware (`ReadOwnFirmware`: the maker's brand, `MakerBrand`, and
  "<brand> firmware"), with no model in it: the record's model is the winner of its sources (two passive ones take turns, a frame may
  name the device's address with a model of its own), so a model that changes never moves or removes the line, and the matcher reads
  the model at match time (findings INV-4k). The text must name the maker as words of its own; the card must be the maker's (`CardIsMaker`: the IEEE organisation of the card
  and the maker are one maker by string relation, never by a list's rows); the version must be one the generic reader understands
  (`versionscheme.Shape`) and orders only with another of its own shape and codes (`CompareShaped`). One firmware is one line: a line of
  part o of the same maker another source holds (an nmap CPE, an agent, a person) with the same version leaves the announcement without a line of its own
  (`withoutRepeated`). A display longer than its field is clipped where a line is stored. `TestDerivedFirmware*` (`StaysWhenTheModelChanges`,
  `OfALongModelIsWritten`), `core/productid` `TestDeriveStatement`, `TestReadStatementForIsTheMakersFirmwareWhateverTheModel`.
- **INV-45** An OS or firmware a person declared is a software line the matcher reads as the device's OS, and a stored decision on
  the device.
- **INV-10** A product added by hand is matched against the exploited lists at once (`KEV` port); `inventory.match.changed` is
  emitted only for a newly matched CVE.
- **INV-15** `DevicesRunning` answers "yes" for an exact product key and "maybe" for a vendor-only match of a "multiple products"
  entry. Both read one maker and one product however each list spells them (`productid.LooseKey`, `productid.MakerKey`,
  `productid.SameMaker` for the device's own maker: "Fortinet, Inc." of its card is CISA's "Fortinet"); `HasDevice` reads the maker
  the same way. `TestDevicesRunning_AMakersLegalNameIsTheListsMaker`. A program's line, a vendor's own package's
  and a picked line also answer under their further names (`productid.LineNames`, `productid.PackageNames`), as findings opens on them
  (findings INV-4l). `TestDevicesRunning_AFurtherStemOfTheLine`. A program an agent found, also with a version a person gave it
  (`installedLine`), answers under what a list calls its maker's desktop app (`productid.InstalledNames`) and never for a product the
  reviewed names say it is not (the server of its name). `TestDevicesRunning_ADesktopAppIsNotTheServerOfItsName`.
- **INV-30** `MatchInput` also gives the newest agent-reported and SNMP-reported OS, even when a person's value wins the field. Each
  software row names the person who entered its version (`MatchSoftware.SetBy`, "" for a source's reading). It gives the newest model
  the device stated to Vedette's own SNMP read (`SNMPModel`, with `SNMPModelAt`: source `snmp`, never a passive LLDP, mDNS or SSDP
  statement, which any host can send), whatever source won the device's model: findings decides on a vendor's record of other hardware
  only with it (findings INV-16h). A write that changes it matches the device again (`deviceView.snmpModel`,
  `TestDeviceViewCoversTheMatchInput`).

**Devices and people**
- **INV-4** A device added by hand: a unique IPv4, bounded name, vendor, product and version, or its maker alone (no software line, an
  address or a name needed, no version: `TestAddDeviceWithAMakerOnly`); a duplicate software is 409.
- **INV-5** A device a person added is in the automatic scans by default, however it was added: by hand (with an address or not yet,
  whoever adds it), by an import, "I have it", or from the found devices, inside or outside the networks (`scanFacts.included`: read
  from the row, so no way of adding has to turn it on). Unticking scan at the add or the import (`AddInput.Scan`, `Import(…, scan)`
  false) turns its network scan off; true stores the choice and is an administrator's (403 `forbidden` from another role). Adding a
  found device outside the networks queues its first check (`scan_on`). A split keeps what held the device back (network scan off,
  never scan: `TestSplit_KeepsWhatHeldTheDeviceBack`). SNMP is not read by itself on a device added by hand until a
  person turns it on. `TestContract_INV5_AddWithScanIsAnAdministratorsChoice`, `TestContract_INV5_ManualDevicesAreScannedByDefault`,
  `TestContract_INV5_AddingAFoundDeviceQueuesItsFirstCheck`.
- **INV-37** Network scan and SNMP are on, off or default per device (`scan_source`, `snmp_source`; the network scan is on by
  default; SNMP is on for a discovered device, off for one added by hand; a person may set default again, which clears the stored choice). A change is audited. Network
  scan on is the device included in the automatic scope (INV-62) at whatever address it has now; off keeps it out of every automatic
  scan even inside a network. A join rule keeps the kept row's own network scan setting (an audit line when it drops a person's on);
  a person's merge carries on; off on either row wins. The CSV export writes the stored values (`network_scan`, `regular_scan`); an
  import keeps a file's off and never and never takes its on. `TestContract_INV37_ASourceGoesBackToItsDefault`,
  `TestAJoinRuleNeverIncludesADevice`, `TestContract_INV13_ImportWithScanAndTheExportRoundTrip`.
- **INV-56** The agent source can be switched off per device; while off, every agent's data for that device is refused.
- **INV-55** A device's three sources (network scan, SNMP, agent) and their states are decided on the server
  (`GET /inventory/devices/{id}/sources`). The agent row says `cert_changed` (red, button: the install command again) when the
  device's agent pins a certificate authority the box no longer has (a reinstall or a data purge made a new one): the box heard
  the device's address refuse its certificate at least twice in the last two hours (`Config.TLSRefusals`: osquery's "bad record
  MAC" or the alert unknown_ca, never a browser's refusal; kept in memory since the start, `refused` says since when and how
  often), or its osquery agent is quiet or never reported and was last seen before the CA in use began (`Config.TrustSince`).
  An agent that reports, a Wazuh agent and the box itself never say it; a person's off switch wins.
- **INV-9** A device a sensor finds is not approved and is never in the Devices list until a person adds it (or its agent's first
  report does, INV-25); `inventory.asset.discovered` is always emitted. One rule gives every device its state (`DeviceState`,
  `stateSQL` in `quiet.go`): ignored, added (approved), seen (INV-49) or review. The Devices list (`approved=true`), To review and
  its Seen briefly group (`approved=false`), the row and page text (`Device.state`), the counts and `ToReviewIDs` all read it,
  as endpoint tools keep discovered devices apart from the ones people manage. `DeviceCounts` (Home's devices tile) counts the
  added devices the Devices list holds, and To review. `TestContract_DeviceLifecycleMatrix`. The discovered event asks for a match
  (`AssetEvent.Match`), so a new device is matched at once, not by the next hourly pass (`TestCheckState_NewDeviceAsksForAMatchAtOnce`).
  `CatalogueSettled` returns at once unless the stored lines were identified under another catalogue, then when the catalogue job's first
  run of this start ends: findings holds its first matches until then (`TestCatalogueSettled_*`).
- **INV-49** A device with only private Wi-Fi addresses that shows nothing to look at (state seen) is in To review's collapsed Seen
  briefly group, outside the To review count and with no new-device notice; once it shows a reason, its review is sticky
  (`review_earned_at`).
- **INV-59** (S-INV-3) **Removing a device deletes it and everything known about it, and nothing keeps it out.** `DeleteDevice` deletes
  the row and every module's part in one write (core/lifecycle; the history of its software, `inv_software_event`, included:
  `TestContract_DeleteDeviceRemovesItsSoftwareHistory`) and writes nothing more: no removal list, no tombstone, no rule in any reader.
  Seen again, it is a new device (under To review, or Seen briefly, INV-49, with the new-device notice), and its card is unknown to
  `KnownMACs` again (`TestContract_INV59_ADeletedDeviceSeenAgainIsANewDevice`). A device added by hand at its address takes its card
  when it is seen there, and a device check's list lands on it (`TestContract_INV59_AHandAddedDeviceTakesTheCardOfADeletedOne`).
  Known but not watched is Ignore (INV-38), the one visible exclusion; the delete dialog steers to it when the device was seen in the
  last 24 hours and says when a removed one comes back (at every network sweep for a device with no card address). One rule stays:
  a list (software, services) with neither a card nor an agent key never makes a device (a list is what a device runs, not who it
  is): it attaches only to the device its report's observations made (`TestContract_INV59_AListWithNoCardAndNoKeyMakesNoDevice`).
  With an agent bound to the device and the Agents module on, the person chooses (`?agent=`): `stop` (admin) hands the agent to
  agent-intake inside the delete (`lifecycle.Delete.StopAgent`): its node goes, and its token when it was made for this device alone;
  a token other machines share stays, so osquery on that machine enrols again by itself within minutes (the dialog says so: uninstall
  it or revoke the token); `keep` leaves the agent running and its next report adds the device back. With the module off there is no
  choice (`Detail.agent` false). The audit row `inventory.delete` names the choice. Migration 0011 dropped `inv_removed` and
  `inv_removed_id` (forward-only: the machines they kept out come back once if they are still on the network,
  `TestMigrationRemovalDropKeepsTheStoredDevices`). `TestContract_INV59_AnAgentOfAModuleThatIsOffIsNoChoice`, agent-intake
  `TestContract_RemovingADeviceWithAnAgent`.
- **INV-25** An osquery machine's first report approves the device it enrolled for (`ApproveEnrolled`, called by agent-intake).
- **INV-74** An agent is bound to the device its report reached by address when it reports one of the device's cards (the main
  MAC or one of its other addresses', seen on the device by something other than an agent), so a card that is down, or a MAC once
  seen on the row, never leaves the agent unbound (`TestContract_AnAgentIsBoundToADeviceWithAnotherCard`). A device with no such
  card takes only an agent that reports every MAC seen on it. Another machine's row is never taken, whatever that machine's agent
  claims and however often it reports (`TestContract_AnAgentsOwnClaimNeverBindsItToAnotherMachinesRow`), and a binding is never
  overwritten.
- **INV-26** `approved_at` is set by a person's approval or an agent's first report. One naming rule gives every device its shown
  name (`DisplayName`, web `displayName` the same; both run the cases of `testdata/naming.json`): a person's name; the host name
  unless it is a factory name that holds the device's own MAC (all 12 hex digits or the last 6, `FactoryName`); a hand-added device's
  first product; its maker and model when the maker is not only the network card's (MAC prefix), a model with no maker, or a stated
  maker alone; the factory host name; the card's maker with the model; the OS or firmware product it states; "<maker> device"; its
  IP. A model that starts with the maker's first word is shown alone (`MakerModel`). On the device pages only (INV-67), the maker and
  model are the ones the page shows: an applied maker of another company (first word) takes the card maker's place and an applied
  model fills a missing one, ranked with a stated pair (an applied maker alone ranks below the OS product), and the name then carries
  "not confirmed"; every other reader (findings, notify, audit, reports, the AI, MCP) names the device from what the sources observed
  (`TestDisplayName_AppliedMakerOnPagesOnly`, `TestNoMatchingReaderSeesApplied`; the web screens outside the device pages that list
  Devices rows, the finding's firewalls, the scan dialogs and runs and the search, name them through `observedName`). Two makers are one
  company when their first words match, case and punctuation aside (`SameMaker`: "Apple" and "Apple, Inc."). The list's second line never puts a card-only maker
  before a model. The box is just seen on every read.
- **INV-36** The name a person gives (`user_name`) is separate from the host name the network reports.
- **INV-38** An ignored device is known, not watched: every scan and SNMP policy refuses it (the scope says `ignored` before anything
  else a person's consent could cross), and its findings are listed apart. Ignoring changes no stored setting, so un-ignoring
  restores them.
- **INV-51** `DeviceRefs` says both whether a device is approved and whether it is ignored.
- **INV-46** A device's manual-source time is when a person last entered something, never a report.
- **INV-47** A value a person entered keeps winning; the device page says when a trusted source reads another (`detected_differs`),
  and the person can use it or keep theirs (`inv_detected_keep`). A person's OS that a source contradicts is not a difference but
  its own block (`os_correction.disagrees`); Use detected and Keep take it the same way, and a kept one clears `disagrees` until
  the sources read another value. A keep holds for the pair (the person's value, the value read): when the person's value of the
  field changes (set, cleared, Use detected) every keep of that field goes. Within that pair a reading that goes A → B → A stays
  quiet on A again (the keep of A remains), and a second Keep of a kept value is 409 `detected_changed`.
- **INV-11** Deleting a device deletes its findings (the count is shown first); nothing keeps the device out afterwards (INV-59).
- **INV-27** Device kinds come from `content/devicetypes/types.json`; each kind acts as one of the base kinds for fragility and
  scanning.
- **INV-20** `TrustedKind` is true for a kind from a person or an agent, or from SNMP/nmap on an approved device. `DevicesOfKind` lists a device while any such trusted observation names one of the kinds, whatever type wins (`trustedKindUnion`): a passive statement that outranks an approved nmap router keeps it on the never-touch list (`TestNeverTouchKeepsAScanRouterAStatementOutranks`).
- **INV-40** The device badge comes from findings (`RiskSource.DeviceStatuses`); with findings off no device has one. Its count is open findings, the unit of every findings list. The merge preview's `exploited` is the open findings exploited or under attack of the devices taken (`ExploitedCounter`, the same adapter); with findings off it is 0.

**Scanning scope and safety**
- **INV-6** LAN ranges: at most 16, each with an explicit prefix and no host bits, private (RFC 1918) or shared (100.64.0.0/10)
  only.
- **INV-7** Turning on active scanning needs one day; no network is valid (the automatic scope is then the devices included one by
  one, and no sweep runs). Adding a network, or turning active scanning on, is the administrator's word that the company runs what is
  in the scope and may scan it (only internal ranges get in, INV-6): the write stores who and when (`attest`, `scope_confirmed_at/_by`)
  and asks for no tick. A write that adds nothing keeps the record. On a box that was never told to scan (setup's scan switch off) adding
  a network records nothing: turning scanning on does. Without the record no active packet leaves the box.
  `TestContract_INV7_ActiveScanNeedsScopeAndWindow`, `TestContract_INV7_SetupWithNoNetworkTurnsScanningOn`, `TestContract_INV7_AddingANetworkDoesNotStartAListeningBox`.
- **INV-62** One function decides a device's place in the automatic scope (`ScopeOf`, `scope.go`): in order the box and its decoys
  (`BoxIPs`), ignored, no address, an address that is not local, an exclusion, the network scan turned off; then a device included as
  one (network scan on; paused when it is known only by its address and two cards, or a card of a device a person kept separate from
  it, answered there within `ipTrust`: `address_doubt`; or when it is bound to an agent whose report alone moved it outside the
  networks, `ip_agent_at`: `agent_address`; of an agent with no key only when the network scan was never set; a merge and a split carry the mark with
  the address, `TestAJoinKeepsTheAgentAddressMark`, `TestSplit_KeepsTheAgentAddressMark`), then the networks. Included: its network scan turned on, or never set and
  the device added by hand, or added and in no network (INV-5). `ScanPolicy`, `VulnScanPolicy`
  and `VulnScanPolicies` read it, so does the API's `scan_scope` on the Devices list and the device page (read in one batch for the
  list), and the Devices search's `scan=included|off` (filtered before the list is capped). A person's merge clears the doubt; keeping
  two devices separate does not. `TestContract_ScanScopeEqualsThePolicies`, `TestContract_AddressDoubtPausesAnIncludedAddressOnlyDevice`,
  `TestContract_AnAddressOnlyTheAgentReportedIsPaused`.
- **INV-8** A fragile or unclassified device is scanned lightly once when first seen, afterwards not scanned again (it still hears the passive sensor's multicast discovery question like any device on the LAN, sensor-passive INV-1). A device whose fragile flag no person set is fragile when its type, or the type the order by source alone picks (the network scan's guess a passive statement outranks, INV-44), acts as a fragile kind (`fragileKind`, on every observation and when the fragile kinds are saved, `TestFragileNeverDropsWhenAStatementOutranksTheScan`), and a person's regular-scan types allow such a device only when they hold its type and also the outranked guess's type when that one is fragile (`scanFacts.regularKind`, read alike by the policies, the sweep's `ProtectedIPs` and `sweptAway`; `TestRegularScanTypesReadTheScanGuessToo`, `TestSweepPolicyAndSweptAwayAgreeOnRegularScanTypes`): the device's statement can make its scanning more careful, never less. **One exception for an unknown type** (`ScanDecision.VersionsOnly`): a device whose kind is `unknown`, not fragile, not set to never, in the automatic scope and past its gentle scan stays refused, but when what it most likely is says a scan does not harm it (`versionsMayBeRead`, the only reader of the applier in the policy) sensor-active may read the versions of its services (`-sV`, no `-O`) at a quarter of the rate, once a week at most. It is decided on what the box holds at that moment: a source that is on applies a type, no source applies a careful one, each type stands next to what the box's own rules guess now and to every type the AI layer's reading of the present profile names, sure or not, and a type the AI layer read is of the profile the device has now, while the AI's values may be held (`TestVersionsMayBeRead_OnlyOnWhatTheBoxHoldsNow`). A type applied or withdrawn announces the device (`inventory.asset.updated`, without match), so a scan in progress is held to the policy again; Recog's readings change without that announcement. `VulnScanPolicy`, the weekly scan of every port and the sweep read it as unknown as before (`TestProfileType_AFragileFlagNeverAndAPersonsWordHold`).
- **INV-32** `active` is the one store of the safety settings every LAN engine shares (window, exclusions, rates).

**Lists and readers**
- **INV-12** `GET /inventory/catalog` returns at most 30 entries with a total; curated ids are fixed, exploited-list entries are
  `kev:<vendor>:<product>`. An exploited-list name a curated product covers is that product's entry (its id still finds it). A product
  typed by hand is the exact exploited-list pair, else the curated or catalogue product of that name, else its own key: never every
  product of its vendor.
- **INV-13** CSV import: at most 200 KB and 500 rows; bad rows are reported by number and valid rows still added; the result names
  the created devices in file order (`ids`) and, with scan, how many it included and how many of them outside the networks. A Vedette export (a header with origin and last_seen) imports back whole: its product and version columns are the products a person declared on the device (`; ` between several), each added again; one the product list does not have leaves the device added with a note; a device a person added by its maker alone (origin manual, no product) comes back with that maker, unless not_confirmed lists its vendor (`TestContract_INV13_AMakerOnlyDeviceImportsBackWithItsMaker`); its software column (what the sources read) is never read as a product; a row of it with only an IP is a device. A device without an IP is not doubled by importing the same file again: it is told apart by its host name, else the name a person gave it, else its product.
- **INV-14** `AddManualDevice` runs inside the caller's transaction (feeds); its events are written in that transaction (the event
  log, core/events): announced when it commits, never when it rolls back. So are `SetupScope`'s (core's setup) and `SaveChecks`'s (scan).
- **INV-18, INV-19, INV-21** Readers that other modules use to decide (`DevicesOfKind`, `AssetIDs`, `AddressInUse`, `AddressMap`,
  `KnownMACs`, `AllDevices`, `BoxName`) read every row with no list limit, and return an error, never a short list.
- **INV-33** The device list and the CSV export take the same filters; a list row carries counts, never the software lines.
- **INV-39** `AgentDevice` gives agent-intake a device's agent key and addresses for "ask the agent now". `AgentBindings` gives, in one read, every device bound to an agent node (the agents list names the device each node reads). `ReplaceAgent(old, new, ip)` (`observe.AgentReplacer`, agent-intake INV-34) moves the device bound to the agent `old` and at the address `ip` to `new` in one UPDATE, only when no device is bound to `new`; it reports whether a device moved.

## Preconditions and postconditions
- `AgentKeys(item)` returns the keys an agent's program row is matched by (its product's exploited-list names) and reads or writes nothing; the feed run uses it to tell which public package names a box already reaches.

- **PRE-1** `Record`: a non-manual source, a known field, confidence 0–1, a printable value. **POST-1**: the device is found or
  created unapproved; current values recomputed.
- **PRE-2 / POST-2** `ReplaceSoftware`: a source allowed to send lists; replaces only that source's readings in its scope, then
  resolves every touched line (INV-52). An OS guess is stored without a match key (POST-2d); an item with a CPE but no key takes the
  curated product of that CPE (POST-2c).
- **PRE-2b / POST-2b** `ReplaceServices`, `AddServices`: a hint with a MAC or an IPv4; the device is found by MAC, then IP, or
  created unapproved; a list by address only with no agent key attaches to an existing device and creates none (INV-59), as for
  `ReplaceSoftware`.
- **PRE-3 / POST-3** `ScanPolicy`: whether discovery may scan a device, at what rate, and why (INV-5, 7, 8, 62); never the box. The
  decision names the address it was decided for (`IP`), its scope reason (`Scope`) and whether a person's pick may cross the refusal
  with consent (`Consentable`: turned off, outside the scope, address in doubt; never never-scan, excluded, box,
  ignored, no or non-local address). `VulnScanPolicy` (PRE-3b): `explicit` only when a person picked exactly this device;
  `consented` only when that person also consented to it (it crosses exactly the Consentable refusals). POST-3c/3d: the careful and
  fragile flags.
- **PRE-4 / POST-4** `PATCH /inventory/devices/{id}`: operator; a kind or fragile edit adds a manual observation; a name sets
  `user_name`.
- **PRE-5 / POST-5** `PUT /inventory/settings`: admin, INV-6/7; keeps who allowed the scope, and when, unless a range is added; emits
  `inventory.settings.changed`. PRE-5b: `SetupScope` runs only inside core's setup transaction.

## Forbidden

- **FORBID-1** Overwriting or deleting an old observation (except INV-16's trim, INV-44's expiry of a passive type not heard for 30 days
  and INV-72's removal of a browse name a relay passed on).
- **FORBID-2** Deleting the box device.
- **FORBID-3** Guessing the prefix of a network range.
- **FORBID-4** Another module reading or writing `inv_*` tables.
- **FORBID-5** Sending device data off the box except through a module the customer configured (ai, notify).

## Tables owned (`inv_`)
`inv_address_claim`, `inv_asset`, `inv_asset_address`, `inv_catalogue_pass`, `inv_detected_keep`, `inv_hand_seen`, `inv_identity_applied`, `inv_identity_rejected`, `inv_identity_tally`, `inv_merged_from`, `inv_merged_reading`, `inv_observation`, `inv_os_floor`, `inv_recog`, `inv_recog_dismissed`, `inv_recog_state`, `inv_replaced`, `inv_says`, `inv_separate`, `inv_service`, `inv_setting`, `inv_software`, `inv_software_event`, `inv_software_reading`, `inv_source` (main database; migrations in `modules/inventory/migrations/sqlite`, the schema of a fresh install in `docs/SCHEMA.sql`). No other module writes them; the read-only exceptions are findings' self-checks (`modules/findings/selfcheck.go`) and one join on `inv_asset` in the binary's wiring (`cmd/vedette/risestold.go`). Everything else goes through the `inventory` service.

## Events

Every event is written to the event log (core/events) in the transaction of the change it announces (`write` → `announceTx`; a device
whose address moved is announced first); `RematchAll`, `RematchMany` and `RematchCVEExcept` change nothing themselves and write their
`inventory.match.changed` events in one transaction of their own (`Publisher.Publish`). No write waits for a subscriber: each reads the
log on its own goroutine. The payloads are JSON (`AssetEvent`, `MatchEvent`, `SettingsEvent`): their field names are the contract.

| Event | Subscribers |
|---|---|
| `inventory.asset.discovered` | notify (new-device incident), sensor-active (first light scan; `no_address` is published for it to skip a device with no IPv4 address), findings and feeds (`wiring.go`) |
| `inventory.asset.updated` | notify, scan (stop scanning a device no longer allowed), sensor-active, findings, feeds |
| `inventory.asset.deleted` | sensor-active |
| `inventory.asset.approved`, `inventory.asset.ignored` | notify |
| `inventory.software.changed`, `inventory.match.changed` | findings (`findings.match`, durable: the device is matched again, once for all its events of a page of the log); a software write sends `software.changed` only, `match.changed` comes from a re-match |
| `inventory.settings.changed` | sensor-active, the module container wiring |
| `inventory.asset.unignored` | none today |

Inventory listens to `findings.finding.created`, `findings.finding.urgency_raised` and `honeypot.hit.created` (a device earns review),
and to the feeds events (re-match: `feeds.vuln.new_kev`, `feeds.vuln.updated`, `feeds.ranges.updated`, `feeds.sync.baseline`).

A write that changes what `MatchInput` gives for a device must announce it in its transaction: `inventory.software.changed` for
its software, `inventory.asset.updated` with `match` set for its OS, model or other fields. Findings matches the device again on
these events and drops what it keeps of the device for its pages (`findings.kept-lists`, findings `DevicesChanged`, findings
INV-74). Without the event the device waits for the hourly match pass, and those pages can show the old answer for up to 10
minutes.

## Dependencies

- **Depends on**: `core`, `feeds` (the `KEV` port for matching and the catalogue; with feeds off the catalogue uses
  `content/catalog/kev-products.json` and matches nothing). Optional: agent-intake (`WazuhAgentAddresses`), honeypot (`DecoyIPs`), findings (`DeviceStatuses`;
  `Settle` as `Config.MatchOutcome`: a person's write matched in the request, with what came of it).
- **Used by** (adapters in `cmd/vedette`): findings (`MatchInput`, `SoftwareLines`, `DeviceRefs`, `AssetIDs`, `ToReviewIDs`, `OthersChangedSoftware`), sensor-active
  (`ScanPolicy`, `AddressMap`, `KnownMACs`), scan (`VulnScanPolicy`, `Checks`), feeds (`AddManualDevice`,
  `DevicesRunning`), agent-intake (`ApproveEnrolled`, `AgentDevice`), the selfcheck (`ReadIgnoredIDs`, `ReadDeviceIDs` on its read-only handle), response, ai and logs (`DevicesOfKind`), reports, ai,
  honeypot and the exposure gateway (`AllDevices`), notify and audit names (`DeviceRefs`), core setup (`SetupScope`), the reach
  audit (`Catalog.Curated`).

## When off

No routes; the Devices list is empty; sensors and agent-intake have nowhere to write; findings gets no new matches; scan has no
internal targets; "Do you have it?" is `null`. Data is kept.
