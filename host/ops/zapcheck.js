// zapcheck.js (a standalone script of ZAP, run by the plan before the AJAX spider, the active scan and each report) says whether
// the link guard (vedette-guard) kept working up to there: ZAP disables a script whose call fails outside the script's own code, and
// nothing of the guard then runs. A guard that stopped locks the context (no job requests anything more) and writes "error"; a
// context still locked (the guard locked it, or it never armed) writes "locked"; a guard that works writes "checked", which the host
// needs to see after "armed" (a check that could not run says nothing).
var Control = Java.type('org.parosproxy.paros.control.Control');
var ES = Java.type('org.zaproxy.zap.extension.script.ExtensionScript');
var Model = Java.type('org.parosproxy.paros.model.Model');
var FileOutputStream = Java.type('java.io.FileOutputStream');
function write(line) {
  var f = new FileOutputStream('/zap/wrk/guard.tsv', true);
  try { f.write((line + '\n').getBytes('UTF-8')); } finally { f.close(); }
}
var session = Model.getSingleton().getSession();
var ctx = session.getContext('page');
var s = Control.getSingleton().getExtensionLoader().getExtension(ES.class).getScript('vedette-guard');
if (s === null || !s.isEnabled() || s.isError()) {
  if (!ctx.getExcludeFromContextRegexs().contains('^.*$')) {
    ctx.addExcludeFromContextRegex('^.*$');
    session.saveContext(ctx);
  }
  write('error\tthe link guard stopped: ' + String(s === null ? 'not loaded' : s.getLastErrorDetails() || 'disabled').replace(/[\t\r\n]+/g, ' ').substring(0, 200));
} else if (ctx.getExcludeFromContextRegexs().contains('^.*$')) {
  write('locked');
} else {
  write('checked');
}
