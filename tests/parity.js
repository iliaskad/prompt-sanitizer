// Checks that safeprompt.html and safeprompt_cli.py behave identically:
// same findings, same redacted text (placeholder and fake modes), same restore round trip.
// Needs Node.js + Playwright with Chromium (npm i -D playwright && npx playwright install chromium).
// Run from the repo root:  node tests/parity.js
const { chromium } = require('playwright');
const { execFileSync } = require('child_process');
const fs = require('fs'), os = require('os'), path = require('path');
const root = path.resolve(__dirname, '..');
const CLI = path.join(root, 'safeprompt_cli.py');
const files = [path.join(root, 'examples/sample_prompt.txt'), path.join(__dirname, 'corpus.txt'), path.join(__dirname, 'corpus_names.txt'), path.join(__dirname, 'corpus_domains.txt')];
const py = (args, input) => {
  try { return execFileSync('python3', [CLI, ...args], {input}).toString(); }
  catch (e) { if (e.status === 1) return e.stdout.toString(); throw e; }   // scan: exit 1 = "found something"
};
(async () => {
  const browser = await chromium.launch();
  const page = await browser.newPage();
  const errors = []; page.on('pageerror', e => errors.push(e.message));
  await page.goto('file://' + path.join(root, 'safeprompt.html'));
  let failures = 0;
  const check = (label, a, b) => {
    if (a === b) { console.log(`  ok        ${label}`); return; }
    failures++; console.log(`  MISMATCH  ${label}`);
    const al = a.split('\n'), bl = b.split('\n');
    for (let i = 0; i < Math.max(al.length, bl.length); i++) if (al[i] !== bl[i]) console.log(`    page: ${al[i]}\n    cli:  ${bl[i]}`);
  };
  for (const f of files) {
    const text = fs.readFileSync(f, 'utf8');
    console.log(path.basename(f));
    // 1. findings
    const fmt = s => `${s.start}-${s.end} ${s.type} ${s.src ?? s.source} ${JSON.stringify(text.slice(s.start, s.end))}`;
    const js = await page.evaluate(t => SafePrompt.detect(t), text);
    const cli = JSON.parse(py(['scan', '--json', '--no-ner', f]))[0].findings;
    check(`findings (${js.length})`, js.map(fmt).join('\n'), cli.map(fmt).join('\n'));
    // 2. redacted text, both modes
    for (const mode of ['placeholder', 'fake']) {
      const a = await page.evaluate(([t, m]) => SafePrompt.redact(t, m), [text, mode]);
      const b = py(['redact', '-', '--no-ner', '--no-map', '-q', '--mode', mode], text);
      check(`redact --mode ${mode}`, a, b);
    }
    // 3. restore round trip: redact, then restore the redacted text itself
    const map = path.join(os.tmpdir(), `sp-parity-${process.pid}.json`);
    const red = py(['redact', '-', '--no-ner', '--map', map, '-q'], text);
    const a = await page.evaluate(([t]) => { SafePrompt.redact(t, 'placeholder'); return SafePrompt.restore(SafePrompt.state.lastOutput); }, [text]);
    const b = py(['restore', '-', '--map', map, '-q'], red);
    fs.rmSync(map, {force: true});
    check('restore round trip', a, b);
  }
  if (errors.length) { failures++; console.log('page errors:', errors); }
  await browser.close();
  process.exit(failures ? 1 : 0);
})();
