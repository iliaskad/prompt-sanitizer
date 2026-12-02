// Checks that safeprompt.html and safeprompt_cli.py find exactly the same things.
// Needs Node.js + Playwright with Chromium (npm i -D playwright && npx playwright install chromium).
// Run from the repo root:  node tests/parity.js
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const fs = require('fs'), path = require('path');
const root = path.resolve(__dirname, '..');
const files = [path.join(root, 'examples/sample_prompt.txt'), path.join(__dirname, 'corpus.txt')];
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  await page.goto('file://' + path.join(root, 'safeprompt.html'));
  let failures = 0;
  for (const f of files) {
    const text = fs.readFileSync(f, 'utf8');
    const js = (await page.evaluate(t => SafePrompt.detect(t).map(s => ({start:s.start, end:s.end, type:s.type, source:s.src})), text));
    let py;
    try { py = execFileSync('python3', [path.join(root, 'safeprompt_cli.py'), 'scan', '--json', '--no-ner', f]); }
    catch (e) { py = e.stdout; }                       // exit code 1 just means "found something"
    py = JSON.parse(py)[0].findings.map(s => ({start:s.start, end:s.end, type:s.type, source:s.source}));
    const key = s => `${s.start}-${s.end} ${s.type} ${s.source} ${JSON.stringify(text.slice(s.start, s.end))}`;
    const a = new Set(js.map(key)), b = new Set(py.map(key));
    const onlyJs = [...a].filter(x => !b.has(x)), onlyPy = [...b].filter(x => !a.has(x));
    console.log(`${path.basename(f)}: page ${a.size}, cli ${b.size}` + (onlyJs.length || onlyPy.length ? '  MISMATCH' : '  ok'));
    onlyJs.forEach(x => console.log('  only page:', x)); onlyPy.forEach(x => console.log('  only cli: ', x));
    failures += onlyJs.length + onlyPy.length;
  }
  await browser.close();
  process.exit(failures ? 1 : 0);
})();
