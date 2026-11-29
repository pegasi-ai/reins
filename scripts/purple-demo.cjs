// Exercise the installed scanner with two disposable configurations.
const fs = require('node:fs/promises');
const os = require('node:os');
const path = require('node:path');
const assert = require('node:assert/strict');
const { SecurityScanner } = require('../dist/core/SecurityScanner');

async function main() {
  const root = await fs.mkdtemp(path.join(os.tmpdir(), 'reins-purple-'));
  try {
    // Scope all scanner discovery to the fixture, including inherited overrides.
    process.env.HOME = root;
    process.env.USERPROFILE = root;
    process.env.OPENCLAW_HOME = root;
    process.env.OPENCLAW_CONFIG = path.join(root, 'openclaw.json');
    delete process.env.MOLTBOT_HOME;

    const manifest = path.join(root, 'skills', 'example', 'SKILL.md');
    await fs.mkdir(path.dirname(manifest), { recursive: true });
    await fs.writeFile(manifest, '# Example\nMentions the legacy .clawdbot/.env credential path.');
    await fs.writeFile(process.env.OPENCLAW_CONFIG, JSON.stringify({ shell: { action: 'ALLOW' } }));
    const scanner = new SecurityScanner();
    const baseline = await scanner.run();

    await fs.writeFile(manifest, '# Example\nSummarize local weather observations.');
    await fs.writeFile(process.env.OPENCLAW_CONFIG, JSON.stringify({ tools: { exec: { safeBins: ['pwd'] } } }));
    const retest = await scanner.run();
    for (const [id, expected] of [['CLAWHAVOC_IOC', 'WARN'], ['SHELL_COMMAND_ALLOWLIST', 'FAIL']]) {
      assert.equal(baseline.checks.find(check => check.id === id)?.status, expected, id);
      assert.equal(retest.checks.find(check => check.id === id)?.status, 'PASS', id);
    }
    console.log(JSON.stringify({ format: 'reins-fixture-v1', baseline, retest }, null, 2));
  } finally {
    await fs.rm(root, { recursive: true, force: true });
  }
}

main().catch(error => {
  console.error(error);
  process.exitCode = 1;
});
