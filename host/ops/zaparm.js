// zaparm.js (a standalone script of ZAP, run once by the plan) lifts the lock of the context "page" once the link guard (vedette-guard,
// an httpsender script) works: it hands a copy of the guard a test page with one destructive link, sends that link through ZAP's own
// HTTP sender (so the guard ZAP runs for every request must block it), and checks the request went to the guard's closed port.
// Anything else leaves the context locked and "armed" unwritten; "armed" is written last, once the lock is gone.
var Control = Java.type('org.parosproxy.paros.control.Control');
var ES = Java.type('org.zaproxy.zap.extension.script.ExtensionScript');
var HSS = Java.type('org.zaproxy.zap.extension.script.HttpSenderScript');
var HttpSender = Java.type('org.parosproxy.paros.network.HttpSender');
var HttpMessage = Java.type('org.parosproxy.paros.network.HttpMessage');
var HttpURI = Java.type('org.apache.commons.httpclient.URI');
var Model = Java.type('org.parosproxy.paros.model.Model');
var FileOutputStream = Java.type('java.io.FileOutputStream');
var ArrayList = Java.type('java.util.ArrayList');
var System = Java.type('java.lang.System');
var TEST = 'http://vedette-guard.invalid/';
var es = Control.getSingleton().getExtensionLoader().getExtension(ES.class);
var s = es.getScript('vedette-guard');
function usable() { return s !== null && s.isEnabled() && !s.isError(); }
if (!usable()) throw new Error('the link guard is not enabled');
// ZAP may close the script's context while another thread runs it (the plan's first request): get the guard again and retry.
var ok = false, last = null;
for (var attempt = 0; attempt < 3 && !ok; attempt++) {
  try {
    var guard = es.getInterface(s, HSS.class);
    if (guard === null) throw new Error('the link guard does not load');
    var msg = new HttpMessage(new HttpURI(TEST, true));
    msg.setResponseHeader('HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n');
    msg.setResponseBody('<html><body><a href="/vedette-guard-test">Delete</a></body></html>');
    guard.responseReceived(msg, HttpSender.SPIDER_INITIATOR, null);
    ok = true;
  } catch (e) {
    last = e;
    if (String(e).indexOf('already closed') < 0) throw e;
  }
}
if (!ok) throw last;
var probe = new HttpMessage(new HttpURI(TEST + 'vedette-guard-test', true));
try { new HttpSender(HttpSender.SPIDER_INITIATOR).sendAndReceive(probe); } catch (e) {} // refused: the closed port
if (String(probe.getRequestHeader().getURI().toString()).indexOf('127.0.0.1:1') < 0) throw new Error('the link guard did not block its test link');
if (!usable()) throw new Error('the link guard stopped');
var blocks = System.getProperties().get('vedette.guard.block');
if (blocks !== null && blocks !== undefined && blocks.containsKey('.*')) throw new Error('the link guard locked the run already');
// forget the test (its block, its exclude), lift the lock, then say so
if (blocks !== null && blocks !== undefined) {
  var it = blocks.keySet().iterator();
  while (it.hasNext()) if (String(it.next()).indexOf('vedette-guard.invalid') >= 0) it.remove();
}
var session = Model.getSingleton().getSession();
var ctx = session.getContext('page');
var keep = new ArrayList();
var ex = ctx.getExcludeFromContextRegexs();
for (var i = 0; i < ex.size(); i++) { var x = String(ex.get(i)); if (x !== '^.*$' && x.indexOf('vedette-guard.invalid') < 0) keep.add(ex.get(i)); }
ctx.setExcludeFromContextRegexs(keep);
session.saveContext(ctx);
var out = new FileOutputStream('/zap/wrk/guard.tsv', true);
try { out.write('armed\n'.getBytes('UTF-8')); } finally { out.close(); }
