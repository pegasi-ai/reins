'use strict';

const categories = [
  ['AST01', 'Malicious Skills', 'Inspect the skill’s provenance and any indicator found in its manifest.', 'CLAWHAVOC_IOC'],
  ['AST02', 'Supply Chain Compromise', 'Does the installed artifact match a trusted release digest?'],
  ['AST03', 'Over-Privileged Skills', 'Does this skill need every shell capability granted to it?', 'SHELL_COMMAND_ALLOWLIST'],
  ['AST04', 'Insecure Metadata', 'Which parser and schema validated the skill manifest?'],
  ['AST05', 'Untrusted External Instructions', 'Which external instructions can the skill load and who controls their revision?'],
  ['AST06', 'Weak Isolation', 'What boundary separates the skill from host resources?', 'SANDBOX_ISOLATION'],
  ['AST07', 'Update Drift', 'Do the reviewed and deployed versions still match?'],
  ['AST08', 'Poor Scanning', 'Which manifests and file types were inspected, and what was skipped?', 'CLAWHAVOC_IOC'],
  ['AST09', 'No Governance', 'Who owns the skill and where is the approval record?'],
  ['AST10', 'Cross-Platform Reuse', 'Which permissions and safeguards survived the move between platforms?'],
];

const byId = id => document.getElementById(id);
const theme = byId('theme');
const themeKey = 'reins-review-theme';
try {
  const saved = localStorage.getItem(themeKey);
  if (saved === 'dark' || saved === 'light') theme.value = saved;
} catch {
  // Some browsers restrict storage for local files.
}
document.documentElement.dataset.theme = theme.value;
theme.onchange = () => {
  document.documentElement.dataset.theme = theme.value;
  try {
    localStorage.setItem(themeKey, theme.value);
  } catch {
    // The selection still applies to this page.
  }
};
const sources = new Map();
const statuses = ['PASS', 'WARN', 'FAIL'];
function element(tag, text) {
  const node = document.createElement(tag);
  if (text !== undefined) node.textContent = text;
  return node;
}

function optionalString(value) {
  return value == null || typeof value === 'string';
}

function checkScan(scan) {
  if (!Array.isArray(scan?.checks) || !scan.checks.length || typeof scan.timestamp !== 'string' || !scan.timestamp
      || scan.checks.some(c => !c || typeof c.id !== 'string' || !c.id || !statuses.includes(c.status)
        || typeof c.message !== 'string' || (c.remediation != null && typeof c.remediation !== 'string'))
      || new Set(scan.checks.map(c => c.id)).size !== scan.checks.length) {
    throw new Error('Expected a Reins scan with unique check IDs, statuses, messages and a timestamp.');
  }
  return scan;
}

function parseReport(data) {
  if (Array.isArray(data)) {
    if (data.some(f => !f || typeof f.id !== 'string' || typeof f.vulnclass !== 'string'
      || typeof f.severity !== 'string' || typeof f.status !== 'string'
      || ![f.name, f.finding_id, f.task_id, f.verification_status].every(optionalString)
      || (f.evidence_version != null && !Number.isSafeInteger(f.evidence_version))
      || (f.report_stale != null && typeof f.report_stale !== 'boolean'))) {
      throw new Error('Expected an ARTEX Findings JSON export.');
    }
    return ['artex', data];
  }
  if (data?.format === 'reins-fixture-v1') {
    return ['reins', { baseline: checkScan(data.baseline), current: checkScan(data.retest) }];
  }
  if (data?.schema === 1) {
    if (!['ok', 'fail'].includes(data.verdict) || !Array.isArray(data.checks)
      || data.checks.some(c => !c || !['ok', 'fail', 'note'].includes(c.result) || typeof c.text !== 'string')) {
      throw new Error('Expected a Shirudo schema-1 verifier result with a verdict and checks.');
    }
    return ['shirudo', data];
  }
  return ['reins', { current: checkScan(data) }];
}

function table(headers, rows) {
  const wrap = element('div');
  wrap.className = 'scroll';
  const grid = element('table');
  const heading = grid.createTHead().insertRow();
  for (const title of headers) {
    const cell = element('th', title);
    cell.scope = 'col';
    heading.append(cell);
  }
  const body = grid.createTBody();
  const pageSize = 50;
  function showRows(start) {
    body.replaceChildren();
    for (const values of rows.slice(start, start + pageSize)) {
      const row = body.insertRow();
      for (const value of values) {
        const cell = row.insertCell();
        cell.textContent = value ?? 'Not supplied';
        if (statuses.includes(value)) cell.className = value.toLowerCase();
      }
    }
  }
  showRows(0);
  wrap.append(grid);
  if (rows.length > pageSize) {
    let start = 0;
    const controls = element('div');
    controls.className = 'pager';
    const prev = element('button', 'Previous');
    const next = element('button', 'Next');
    const count = element('span');
    count.setAttribute('aria-live', 'polite');
    function pageTo(offset) {
      start = offset;
      showRows(start);
      prev.disabled = start === 0;
      next.disabled = start + pageSize >= rows.length;
      count.textContent = (start + 1) + ' to ' + Math.min(start + pageSize, rows.length) + ' of ' + rows.length;
    }
    prev.onclick = () => pageTo(start - pageSize);
    next.onclick = () => pageTo(start + pageSize);
    controls.append(prev, count, next);
    wrap.append(controls);
    pageTo(0);
  }
  return wrap;
}

function addDetails(title, headers, rows) {
  const box = element('details');
  box.open = true;
  box.append(element('summary', title), table(headers, rows));
  byId('details').append(box);
}

function render() {
  byId('details').replaceChildren();
  byId('results').hidden = sources.size === 0;
  const reins = sources.get('reins');
  const current = new Map(reins?.data.current.checks.map(c => [c.id, c]));
  const baseline = new Map(reins?.data.baseline?.checks.map(c => [c.id, c]));
  byId('reins-summary').textContent = reins ? reins.file : 'No scan loaded';
  if (reins) {
    const pair = Boolean(reins.data.baseline);
    const ids = new Set([...current.keys(), ...baseline.keys()]);
    const changed = id => baseline.get(id)?.status !== current.get(id)?.status;
    const ordered = [...ids];
    if (pair) ordered.sort((a, b) => Number(changed(b)) - Number(changed(a)));
    const rows = ordered.map(id => {
      const check = current.get(id);
      const values = [id];
      if (pair) values.push(baseline.get(id)?.status ?? 'Missing');
      values.push(check?.status ?? 'Missing');
      const earlier = baseline.get(id);
      const observation = check?.message ?? 'Absent from retest';
      values.push(earlier && earlier.message !== observation
        ? 'Before: ' + earlier.message + '\nAfter: ' + observation : observation, check?.remediation ?? '');
      return values;
    });
    const headers = pair ? ['Check', 'Baseline', 'Retest'] : ['Check', 'Scan'];
    const times = pair ? reins.data.baseline.timestamp + ' → ' : '';
    addDetails('Reins · ' + times + reins.data.current.timestamp, [...headers, 'Observation', 'Remediation'], rows);
  }
  const artex = sources.get('artex');
  byId('artex-summary').textContent = artex ? artex.file : 'No findings export loaded';
  if (artex) {
    const rows = artex.data.map(f => [f.finding_id || f.id, f.name || f.vulnclass, f.task_id,
      f.severity, f.status, f.verification_status, f.evidence_version,
      f.report_stale === true ? 'Stale' : f.report_stale === false ? 'Current' : 'Not supplied']);
    addDetails('ARTEX · ' + rows.length + ' reported findings',
      ['Finding', 'Title', 'Task', 'Severity', 'Triage', 'Verification', 'Evidence revision', 'Report'], rows);
  }
  const shirudo = sources.get('shirudo');
  byId('shirudo-summary').textContent = shirudo ? shirudo.file : 'No verifier report loaded';
  if (shirudo) {
    addDetails('Shirudo · reported verdict ' + shirudo.data.verdict,
      ['Verifier result', 'Check or note'], shirudo.data.checks.map(c => [c.result, c.text]));
  }
  const filter = byId('filter').value;
  const rows = [];
  for (const [id, name, question, checkId] of categories) {
    const check = current.get(checkId);
    if ((filter === 'observed' && !check) || (filter === 'missing' && check)) continue;
    rows.push([id + ' · ' + name, question, check ? checkId + ' · ' + check.status : 'Needs evidence']);
  }
  byId('matrix').replaceChildren(rows.length ? table(['Risk', 'Review question', 'Related scan evidence'], rows)
    : element('p', 'No categories match this filter.'));
}

let generation = 0;
byId('open').onclick = () => byId('files').click();
byId('files').onchange = async event => {
  const files = Array.from(event.target.files);
  event.target.value = '';
  if (!files.length) return;
  const request = ++generation;
  const update = new Map();
  let name = '';
  try {
    for (const file of files) {
      name = file.name;
      if (file.size > 8 * 1024 * 1024) throw new Error('Choose an export smaller than 8 MiB.');
      const [kind, data] = parseReport(JSON.parse(await file.text()));
      if (update.has(kind)) throw new Error('Choose one file per source in each import.');
      update.set(kind, { file: name, data });
    }
    if (request !== generation) return;
    for (const [kind, report] of update) sources.set(kind, report);
    render();
    byId('feedback').className = '';
    byId('feedback').textContent = 'Loaded ' + files.map(f => f.name).join(', ') + '.';
  } catch (error) {
    if (request !== generation) return;
    byId('feedback').className = 'error';
    byId('feedback').textContent = name + ' could not be loaded. ' + error.message;
  }
};
byId('clear').onclick = () => {
  generation++;
  sources.clear();
  byId('feedback').className = '';
  byId('feedback').textContent = 'Reports cleared.';
  render();
};
byId('filter').onchange = render;
render();
