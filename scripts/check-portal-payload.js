// Payload harness for the portal's Story screen, card head, pager, solved banner and
// ATT&CK table. One file, two runners: portal_payload_test.go (goja, part of `make test`,
// so CI) and scripts/check-portal-render.sh (jsc, macOS). Not shipped; not a page script.
//
// Each cut-list comment below (an at sign, the partial, the names, an at sign) is replaced, by both runners,
// with those functions cut out of the SOURCE partial (a pane function from "\n  function <name>(" to
// "\n  }\n"; a core-util helper from "const <name> = " to its line end, or to "\n};" when
// the line opens a block). The lists here are the only lists.
//
// Every string field the functions put into markup carries PAY: an attribute break-out
// ("> then a live <img onerror> and <script>), a single-quoted handler, and (in an id) a
// javascript: prefix. The output is then scanned: only the tags and attributes these
// functions write, every attribute double-quoted, every href a hash route ('#'). Each
// payload starts with a marker (@name@) and EXPECT lists, per output, the markers that must
// reach it (a field that is no longer drawn is a stale case, not a pass). N is the payload
// with no marker, for a field the functions map through a closed list (a type, a state, a
// reason key, a number): it may never show raw either.

/*@core-util.tmpl esc cardTypeWord cardTypeMark cardStateOf cardStarsHTML cardMinutesHTML cardTileHTML@*/

function storyScope(env) {
  var storyView = env.storyView, entry = env.entry, lastPagerSig = null;
  var document = env.document, announce = function () {};
  /*@pane-story.tmpl missionsOf laneOf chapterLabel chapterGroups actOf typeOf entryTab heroHTML progressHTML chaptersHTML freeHTML nextHTML viewedRow cardHeadHTML paintPager playCleared@*/
  return { heroHTML: heroHTML, progressHTML: progressHTML, chaptersHTML: chaptersHTML, freeHTML: freeHTML,
    nextHTML: nextHTML, cardHeadHTML: cardHeadHTML, paintPager: paintPager, playCleared: playCleared };
}

function matrixScope(env) {
  var story = env.story, rows = env.rows, failedAt = 0, onlyStory = env.onlyStory, lastSig = null;
  var opened = new Map(), document = env.document;
  /*@pane-matrix.tmpl reasonText laneOf coverageOf chapterOf canOpen colHTML legendHTML focused refocus paint@*/
  return { paint: paint };
}

var PAY = '"><img src=x onerror=alert(1)><script>alert(1)</script>\' onmouseover=\'alert(1)';
var N = PAY;
function P(k) { return '@' + k + '@' + PAY; }
function ID(k) { return 'javascript:alert(1)//' + P(k); }
function fakeDocument() {
  var els = {};
  return { activeElement: null, getElementById: function (id) { return els[id] || (els[id] = { innerHTML: '', dataset: {} }); } };
}

// The Story, its journey rows (ranked A solved, B current, C not reached; Free play F1
// closed, F2 open) and the ATT&CK table's body.
var ACT = N + 'act';
var CH1 = { number: 1, title: P('chapterTitle') };
var tech = { tacticName: P('tacticName'), techniqueId: P('techniqueId'), techniqueName: P('techniqueName') };
var A = { id: ID('idA'), act: ACT, chapter: CH1, status: 'solved', lane: 'ranked', type: 'evade', bridge: P('bridgeA'),
  card: { title: P('titleA'), summary: P('summaryA'), level: 2, minutes: 10, attack: { primary: tech } } };
var B = { id: ID('idB'), act: ACT, chapter: CH1, status: 'current', lane: 'ranked', type: N, card: { title: P('titleB'), attack: { primary: tech } } };
var C = { id: ID('idC'), act: ACT, chapter: { number: N, title: N }, status: N, lane: 'ranked', title: P('titleC'), card: { level: N, minutes: N } };
var F1 = { id: ID('idF1'), lane: 'unranked', locked: true, card: { title: P('titleF1') } };
var F2 = { id: ID('idF2'), lane: 'unranked', locked: false, status: 'locked', card: { title: P('titleF2'), summary: P('summaryF2') } };
var rows = [A, B, C, F1, F2], ranked = [A, B, C], lane = [F1, F2];
var d = { missions: rows, current: B.id, total: 3, solved_count: 1, score: 10, detail: { id: B.id } };
var done = { missions: rows, current: null, total: 3, solved_count: 3, score: N };
var sv = { id: N, title: P('storyTitle'), summary: P('storySummary'), cards: [{ id: F1.id, type: N }],
  acts: [{ id: ACT, number: 1, intro: P('actIntro'), bridge: P('actBridge'), challenges: [] }],
  epilogue: { title: P('epilogueTitle'), text: P('epilogueText') } };
var mtech = { tacticName: P('mTacticName'), techniqueId: P('mTechniqueId'), techniqueName: P('mTechniqueName') };
var MR = { id: ID('mIdR'), type: N, lane: 'ranked', card: { title: P('mTitleR'), summary: P('mSummaryR'), level: N, attack: { primary: mtech } } };
var MO = { id: ID('mIdO'), lane: 'outside', card: { title: P('mTitleO') } };
var MU = { id: F2.id, lane: 'unranked', card: { title: P('mTitleU') } };
var mstory = { acts: [{ number: 1, challenges: [MR.id] }], cards: [MR, MO, MU, { id: 5 }], matrix: { version: P('mVersion'), columns: [
  { order: 1, tacticId: P('mTacticId'), name: P('mColName'), state: 'covered', challenges: [MR.id, MO.id, MU.id, 'absent'] },
  { order: 2, tacticId: N, name: P('mColExcluded'), state: 'excluded', reasonKey: N },
  { order: N, tacticId: N, name: P('mColNone'), state: N, challenges: N }] } };

var html = {};
var doc = fakeDocument();
var s = storyScope({ storyView: sv, entry: 'story', document: doc });
html.hero = s.heroHTML();
html.progress = s.progressHTML(d, ranked);
html.chapters = s.chaptersHTML(ranked);
html.free = s.freeHTML(lane);
html.next = s.nextHTML(d, ranked);
html.epilogue = s.nextHTML(done, ranked);
html.headStory = s.cardHeadHTML(B);
html.headFree = s.cardHeadHTML(F2);
s.paintPager(d);
html.pager = doc.getElementById('pj-pager').innerHTML;
s.playCleared(A);
html.banner = doc.getElementById('pj-banner').innerHTML;
var s2 = storyScope({ storyView: { id: P('storyId') }, entry: 'matrix', document: fakeDocument() });
html.heroId = s2.heroHTML();
html.headMatrix = s2.cardHeadHTML(B);
var mdoc = fakeDocument();
matrixScope({ story: mstory, rows: rows, onlyStory: false, document: mdoc }).paint();
html.matrix = mdoc.getElementById('pane-matrix-page').innerHTML;

var EXPECT = {
  hero: 'storyTitle storySummary', heroId: 'storyId', progress: '',
  chapters: 'idA idB idC chapterTitle actIntro actBridge titleA summaryA titleB tacticName techniqueId',
  free: 'idF1 idF2 titleF1 titleF2 summaryF2', next: 'titleB bridgeA', epilogue: 'epilogueTitle epilogueText',
  headStory: 'chapterTitle titleB tacticName techniqueId techniqueName', headFree: 'titleF2',
  headMatrix: 'tacticName techniqueId titleB', pager: 'titleA titleC', banner: 'titleA bridgeA',
  matrix: 'mVersion mTacticId mColName mColExcluded mColNone mTitleR mSummaryR mTechniqueId mTechniqueName mTacticName mTitleO mTitleU mIdR mIdO',
};

var TAGS = ' a button div h2 h3 input label li nav ol p progress section span ul ';
var ATTRS = ' class id href rel role type value max checked ';
function scan(name, h, bad) {
  var tag = /<\/?([A-Za-z][\w-]*)([^>]*)>/g, t, a;
  var attr = /^\s+([^\s"'=<>\/]+)(?:="([^"]*)")?/;
  while ((t = tag.exec(h))) {
    if (TAGS.indexOf(' ' + t[1].toLowerCase() + ' ') < 0) bad.push(name + ': a <' + t[1] + '> tag');
    var rest = t[2];
    while ((a = attr.exec(rest))) {
      var n = a[1].toLowerCase();
      if (ATTRS.indexOf(' ' + n + ' ') < 0 && n.indexOf('aria-') !== 0 && n.indexOf('data-') !== 0) bad.push(name + ': an attribute ' + n);
      if (n === 'href' && String(a[2]).charAt(0) !== '#') bad.push(name + ': an href that is not a hash route: ' + a[2]);
      rest = rest.slice(a[0].length);
    }
    if (rest.trim() !== '') bad.push(name + ': attribute text that is not name="value": ' + rest);
  }
}

var out = { problems: [], missing: [], outputs: 0 };
Object.keys(EXPECT).forEach(function (k) {
  if (typeof html[k] !== 'string') { out.missing.push(k + ': no output'); return; }
  out.outputs++;
  scan(k, html[k], out.problems);
  EXPECT[k].split(' ').filter(Boolean).forEach(function (m) {
    if (html[k].indexOf('@' + m + '@') < 0) out.missing.push(k + ': ' + m);
  });
});

if (typeof print === 'function') {
  out.problems.forEach(function (p) { print('FAIL: ' + p); });
  out.missing.forEach(function (m) { print('MISSING: ' + m); });
  print('payload: ' + out.outputs + ' outputs, ' + out.problems.length + ' problems, ' + out.missing.length + ' missing');
  if (out.problems.length || out.missing.length) throw new Error('check-portal-payload: failed');
  print('OK');
}
