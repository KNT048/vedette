// The web scan's link guard (an httpsender script of ZAP). On each HTML page the spider or the AJAX spider reads, it finds the
// links and forms whose label, or whose address, says they delete, reset or sign out, and keeps ZAP from requesting them: a URL
// without a query leaves the context "page" (no spider queues it), and every such URL is sent to a closed port of the container
// instead of the target, whichever job asks for it (ZAP compares a context's excludes with a URL without its query). Any request
// whose address has one of the address words is sent there too, wherever ZAP found it (robots.txt, a sitemap, a redirect).
// It fails closed: the plan starts with the context locked (the exclude LOCK), zaparm.js lifts the lock once this script works,
// and any error here locks the context again and sends every later request to the closed port.
//
// Its state is shared by every copy ZAP makes of the script (one per thread or context) through the JVM's system properties:
// the blocked URLs, the paths ZAP requested, the paths left out and the lines said once. It writes zapGuardFile: "x" a URL left
// out, "p" a path of the root or the plan's page that only a destructive form's submission to it was blocked on (still scanned),
// "c" a path left out by a query that ZAP requested all the same (another link, another query), "error", "overflow", "incomplete"
// (a URL too long to name).
var HttpSender = Java.type('org.parosproxy.paros.network.HttpSender');
var Model = Java.type('org.parosproxy.paros.model.Model');
var Source = Java.type('net.htmlparser.jericho.Source');
var Canon = Java.type('org.zaproxy.zap.spider.URLCanonicalizer');
var FileOutputStream = Java.type('java.io.FileOutputStream');
var Pattern = Java.type('java.util.regex.Pattern');
var URI = Java.type('java.net.URI');
var System = Java.type('java.lang.System');
var Map = Java.type('java.util.concurrent.ConcurrentHashMap');
var HttpURI = Java.type('org.apache.commons.httpclient.URI');
var BLOCKED = 'http://127.0.0.1:1/';
var CONFIG = __VEDETTE_GUARD_CONFIG__; // written by the host (zapGuardScript): the page, the words, the caps
var LOCK = '^.*$';
var MARK = '^(?:)';
var ALL = '.*';
var OUT = '/zap/wrk/guard.tsv';
var TEST = 'http://vedette-guard.invalid'; // zaparm.js's test page: never written
var MAXBODY = 3 << 20;
var MAXLINE = 1000;
var PAGE = CONFIG.page;
var LABEL_WORDS = CONFIG.labelWords;
var URL_WORDS = CONFIG.urlWords;

// state is one of the guard's shared maps, made once for the run.
function state(name) {
  var p = System.getProperties(), k = 'vedette.guard.' + name;
  var m = p.get(k);
  if (m === null || m === undefined) { p.putIfAbsent(k, new Map()); m = p.get(k); }
  return m;
}
function blocks() { return state('block'); } // regex (or "POST " regex) -> its Pattern
function counted(kind) { return state('n.' + kind); } // the blocks of one cap: "path", "query", "form" 
function seen() { return state('seen'); } // origin+path (lower case) of a request ZAP sent -> true
function left() { return state('left'); } // origin+path (lower case) of a URL left out -> true
function said() { return state('said'); } // a line written once -> true
// write appends a line with a stream an interrupted spider thread cannot close under it (an NIO channel can).
function write(line) {
  var f = new FileOutputStream(OUT, true);
  try { f.write((line + '\n').getBytes('UTF-8')); } finally { f.close(); }
}
function once(line) {
  if (said().putIfAbsent(line, true) !== null) return;
  try { write(line); } catch (e) { said().remove(line); throw e; }
}
function clean(s) { return String(s).replace(/[\t\r\n]+/g, ' ').substring(0, 200); }
function context() { return Model.getSingleton().getSession().getContext('page'); }
// lock stops the run's requests: the context excludes everything and every later request goes to the closed port. Said once per
// kind, locked or not (before the guard is armed the context is locked already, and the line still says why it never armed).
function lock(why) {
  blocks().put(ALL, Pattern.compile(ALL));
  var ctx = context();
  if (!ctx.getExcludeFromContextRegexs().contains(LOCK)) {
    ctx.addExcludeFromContextRegex(LOCK);
    Model.getSingleton().getSession().saveContext(ctx);
  }
  once(why);
}
function labelWord(s) {
  if (!s) return null;
  var n = ' ' + String(s).toLowerCase().replace(/[^0-9a-zà-ỹđ]+/g, ' ') + ' ';
  for (var i = 0; i < LABEL_WORDS.length; i++) if (n.indexOf(' ' + LABEL_WORDS[i] + ' ') >= 0) return LABEL_WORDS[i];
  return null;
}
function urlWord(u) {
  if (!u) return null;
  var n = ' ' + String(u).toLowerCase().replace(/[^a-z]+/g, ' ') + ' ';
  n = n.replace(/ log out /g, ' logout ').replace(/ log off /g, ' logoff ').replace(/ sign out /g, ' signout ').replace(/ shut down /g, ' shutdown ');
  for (var i = 0; i < URL_WORDS.length; i++) if (n.indexOf(' ' + URL_WORDS[i] + ' ') >= 0) return URL_WORDS[i];
  return null;
}
// parts is a URL's origin (scheme://host[:port], lower case, no port of the scheme's own), its raw path and its raw query.
function parts(url) {
  var u = new URI(String(url));
  var scheme = String(u.getScheme()).toLowerCase(), host = String(u.getHost() || '').toLowerCase(), port = u.getPort();
  if (port === 80 && scheme === 'http' || port === 443 && scheme === 'https') port = -1;
  return { origin: scheme + '://' + host + (port > 0 ? ':' + port : ''), path: String(u.getRawPath() || '') || '/', query: u.getRawQuery() === null ? '' : String(u.getRawQuery()) };
}
function full(p) { return p.origin + p.path + (p.query ? '?' + p.query : ''); }
// pathKey is a URL's origin and path as core keeps an issue's address: lower case, the path up to its first ';'.
function pathKey(p) { return (p.origin + p.path.split(';')[0]).toLowerCase(); }
var PAGEP = parts(PAGE);
function ours(p) { return p.origin === PAGEP.origin || p.origin === TEST; }
function isPage(p) { return p.origin === PAGEP.origin && p.path.replace(/\/$/, '') === PAGEP.path.replace(/\/$/, '') && p.query === PAGEP.query; }
function canon(href, base) {
  if (href === null || href === undefined) return null;
  var h = String(href).trim();
  if (h === '' || h.charAt(0) === '#' || h === '?' || /^(javascript|mailto|tel|data):/i.test(h)) return null;
  var c = Canon.getCanonicalURL(h, base);
  if (!c || !/^https?:\/\//i.test(String(c))) return null;
  try { return parts(String(c).split('#')[0]); } catch (e) { return null; }
}
// note says what was left out, once per URL. For a URL with a query (its path stays in the context: the spiders request it with
// other queries, the active scan attacks those), it also says once whether ZAP requested that path all the same ("c").
function note(kind, p, word, how) {
  if (p.origin === TEST) return;
  var u = full(p);
  if (u.length > MAXLINE && p.query && (p.origin + p.path).length < MAXLINE) u = p.origin + p.path + '?'; // its path is what core keeps
  if (u.length > MAXLINE) { once('incomplete'); return; }
  once(kind + '\t' + u + '\t' + word + '\t' + how);
  if (!p.query) return;
  var k = pathKey(p);
  left().put(k, true);
  if (seen().containsKey(k)) once('c\t' + k);
}
// block adds a block of every request that matches re (a full URL, any case), counted against the cap of its kind: past it, the
// run locks. The test page's blocks count against nothing.
function block(re, kind, cap) {
  var b = blocks();
  if (b.containsKey(re)) return false;
  var n = counted(kind);
  if (re.indexOf(TEST) < 0) {
    if (n.size() >= cap) { lock('overflow'); return false; }
    n.put(re, true);
  }
  b.putIfAbsent(re, Pattern.compile(re.indexOf('POST ') === 0 ? re.substring(5) : re, Pattern.CASE_INSENSITIVE));
  return true;
}
function pathRE(p) { return MARK + Pattern.quote(p.origin + p.path) + '/?(?:[;?].*)?$'; }
// pairsRE matches p's path with every name=value pair of pairs in its query, in any order; namesRE with a value of every name.
function pairsRE(p, pairs) {
  var re = MARK + Pattern.quote(p.origin + p.path) + '/?\\?';
  for (var i = 0; i < pairs.length; i++) if (pairs[i]) re += '(?=(?:.*&)?' + Pattern.quote(pairs[i]) + (pairs[i].indexOf('=') < 0 ? '=?' : '') + '(?:&|$))';
  return re + '.*$';
}
function namesRE(p, names) {
  var re = MARK + Pattern.quote(p.origin + p.path) + '/?\\?';
  for (var i = 0; i < names.length; i++) re += '(?=(?:.*&)?' + Pattern.quote(names[i]) + '=)';
  return re + '.*$';
}
// leave keeps ZAP from requesting p (a link, or a form's target with its method): never the root or the plan's page themselves,
// only a POST to them, or a GET with the form's fields; a path with no query leaves the context, a URL with one is blocked as it is
// (its name=value pairs in any order); a URL whose path is already left out, or has an address word, is left out already.
function leave(p, word, how, method, fields) {
  if (!ours(p)) return; // another origin: out of the plan's context, never requested
  var root = p.path === '/', page = p.origin === PAGEP.origin && p.path.replace(/\/$/, '') === PAGEP.path.replace(/\/$/, '');
  if (how === 'form' && (root || page)) { // the page stays scanned; core keeps what an attack of its forms found open ("p")
    var bare = { origin: p.origin, path: p.path, query: '' };
    if (method === 'POST') {
      if (block('POST ' + MARK + Pattern.quote(p.origin + p.path.replace(/\/$/, '')) + '/?(?:\\?.*)?$', 'form', CONFIG.maxBlocks)) note('p', bare, word, how);
    } else if (fields.length > 0 && block(namesRE({ origin: p.origin, path: p.path.replace(/\/$/, '') }, fields), 'form', CONFIG.maxBlocks)) {
      note('p', bare, word, how);
    }
    return;
  }
  if (root && !p.query || isPage(p)) return;
  if (blocks().containsKey(pathRE(p)) || urlWord(p.path)) return; // its path is left out already
  var get = how === 'form' && method !== 'POST'; // a GET form replaces the action's query with its fields: its path goes
  if (!p.query || get) {
    if (root || page) return;
    if (!block(pathRE(p), 'path', CONFIG.maxExcludes)) return;
    var ctx = context();
    ctx.addExcludeFromContextRegex(MARK + Pattern.quote(p.origin + p.path) + '/?(?:[;?].*)?$');
    Model.getSingleton().getSession().saveContext(ctx);
    note('x', { origin: p.origin, path: p.path, query: '' }, word, how);
    return;
  }
  var names = p.query.split('&');
  if (block(pairsRE(p, names), 'query', CONFIG.maxBlocks)) note('x', p, word, how);
}
function check(href, base, label, how, method, fields, hidden) {
  var p = canon(href, base);
  if (p === null) return;
  var w = labelWord(label);
  if (w === null) w = urlWord(p.path + ' ' + p.query);
  if (w === null && hidden) w = urlWord(hidden);
  if (w !== null) leave(p, w, how, method, fields);
}
// sendingRequest sends a request the guard blocks, or whose address has an address word, to a closed port of the container, and
// keeps the paths of the requests ZAP sends to the target.
function sendingRequest(msg, initiator, helper) {
  try {
    var h = msg.getRequestHeader();
    var p;
    try { p = parts(h.getURI().toString()); } catch (e0) { h.setURI(new HttpURI(BLOCKED, true)); return; } // an address it cannot read: never sent
    var url = full(p);
    var post = String(h.getMethod()).toUpperCase() === 'POST';
    var b = blocks();
    var stop = b.containsKey(ALL);
    if (!stop) {
      var it = b.entrySet().iterator();
      while (it.hasNext()) {
        var e = it.next(), k = String(e.getKey());
        if (k.indexOf('POST ') === 0 && !post) continue;
        if (e.getValue().matcher(url).matches()) { stop = true; break; }
      }
    }
    var w = null;
    if (!stop && !isPage(p)) w = urlWord(p.path + ' ' + p.query);
    if (stop || w !== null) {
      h.setURI(new HttpURI(BLOCKED, true));
      if (w !== null && initiator !== HttpSender.ACTIVE_SCANNER_INITIATOR && !urlWord(p.path)) note('x', p, w, 'address'); // a path with a word: core reads the words itself
      return;
    }
    if (initiator === HttpSender.ACTIVE_SCANNER_INITIATOR || !ours(p)) return; // an attack names the paths the spiders found
    var k = pathKey(p);
    if (seen().putIfAbsent(k, true) === null && left().containsKey(k)) once('c\t' + k);
  } catch (e) {
    try { msg.getRequestHeader().setURI(new HttpURI(BLOCKED, true)); } catch (e1) {}
    try { lock('error\t' + clean(e)); } catch (e2) {}
  }
}
function text(el) { return el === null ? '' : String(el.getTextExtractor().toString()); }
function attrs(el, names) {
  var s = '';
  for (var i = 0; i < names.length; i++) s += ' ' + (el.getAttributeValue(names[i]) || '');
  return s;
}
function responseReceived(msg, initiator, helper) {
  try {
    if (initiator !== HttpSender.SPIDER_INITIATOR && initiator !== HttpSender.AJAX_SPIDER_INITIATOR && initiator !== HttpSender.PROXY_INITIATOR) return;
    var ct = msg.getResponseHeader().getHeader('Content-Type');
    if (!ct || String(ct).toLowerCase().indexOf('html') < 0) return;
    if (msg.getResponseBody().length() > MAXBODY) return; // the spider does not parse a body this big either
    var page = String(msg.getRequestHeader().getURI().toString()).split('#')[0];
    var src = new Source(msg.getResponseBody().toString());
    src.fullSequentialParse();
    var base = page;
    var bt = src.getFirstElement('base');
    if (bt !== null && bt.getAttributeValue('href')) { var bc = canon(bt.getAttributeValue('href'), page); if (bc) base = full(bc); }
    var els = src.getAllElements('a');
    for (var i = 0; i < els.size(); i++) {
      var a = els.get(i), label = text(a);
      if (a.getEndTag() === null) { // an <a> left open: its label is the text up to the next tag
        var from = a.getStartTag().getEnd(), next = src.getNextTag(from);
        var to = next === null ? Math.min(src.length(), from + 200) : Math.min(next.getBegin(), from + 200);
        label = String(src.subSequence(from, to));
      }
      var imgs = a.getAllElements('img');
      for (var m = 0; m < imgs.size(); m++) label += attrs(imgs.get(m), ['alt', 'title', 'aria-label']);
      check(a.getAttributeValue('href'), base, label + attrs(a, ['title', 'aria-label']), 'link', 'GET', [], null);
    }
    els = src.getAllElements('area');
    for (var k = 0; k < els.size(); k++) check(els.get(k).getAttributeValue('href'), base, attrs(els.get(k), ['alt', 'title', 'aria-label']), 'link', 'GET', [], null);
    els = src.getAllElements('form');
    for (var f = 0; f < els.size(); f++) form(els.get(f), page, base);
  } catch (e) {
    try { lock('error\t' + clean(e)); } catch (e2) {}
  }
}
// form checks each way a form submits: every submit button (its label, its formaction and formmethod) with the form's own label,
// action, method, and the values of its hidden fields (a "_method" of delete, an "action" of reset).
function form(el, page, base) {
  var action = el.getAttributeValue('action'), method = String(el.getAttributeValue('method') || 'GET').toUpperCase();
  var own = attrs(el, ['title', 'aria-label']), hidden = '', fields = [];
  var ins = el.getAllElements('input');
  var buttons = [];
  var others = el.getAllElements('select');
  others.addAll(el.getAllElements('textarea'));
  for (var o = 0; o < others.size(); o++) { var on = others.get(o).getAttributeValue('name'); if (on && fields.indexOf(String(on)) < 0) fields.push(String(on)); }
  for (var x = 0; x < ins.size(); x++) {
    var t = String(ins.get(x).getAttributeValue('type') || 'text').toLowerCase(), name = ins.get(x).getAttributeValue('name');
    var sent = ['submit', 'image', 'button', 'reset', 'checkbox', 'radio', 'file'].indexOf(t) < 0; // what a submission always carries
    if (name && sent && fields.indexOf(String(name)) < 0) fields.push(String(name));
    if (t === 'hidden') hidden += ' ' + (ins.get(x).getAttributeValue('value') || '');
    if (t === 'submit' || t === 'image') buttons.push(ins.get(x));
  }
  var bs = el.getAllElements('button');
  for (var y = 0; y < bs.size(); y++) if (String(bs.get(y).getAttributeValue('type') || 'submit').toLowerCase() === 'submit') buttons.push(bs.get(y));
  if (buttons.length === 0) buttons.push(null);
  for (var i = 0; i < buttons.length; i++) {
    var b = buttons[i];
    var label = own + (b === null ? '' : text(b) + attrs(b, ['value', 'title', 'alt', 'aria-label']));
    var to = b !== null && b.getAttributeValue('formaction') !== null ? b.getAttributeValue('formaction') : action;
    var how = b !== null && b.getAttributeValue('formmethod') !== null ? String(b.getAttributeValue('formmethod')).toUpperCase() : method;
    var target = to === null || String(to).trim() === '' || String(to).trim().charAt(0) === '#' ? page : to;
    check(target, base, label, 'form', how === 'POST' ? 'POST' : 'GET', fields, hidden);
  }
}
