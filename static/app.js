'use strict';

const $ = id => document.getElementById(id);
const escapeHTML = value => String(value ?? '—').replace(/[&<>"']/g, character => ({
  '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
}[character]));
const icon = name => `<svg class="icon" aria-hidden="true"><use href="/static/icons.svg#${name}"/></svg>`;
const labels = { NOT_PQC_READY: 'Classical observed', TRANSITIONAL: 'Partial PQC', PQC_OBSERVED: 'PQC observed', UNKNOWN: 'Unknown' };
const colors = { NOT_PQC_READY: 'amber', TRANSITIONAL: 'blue', PQC_OBSERVED: 'green', UNKNOWN: '', HIGH: 'red', MEDIUM: 'amber', LOW: 'green' };
const pageNames = { overview: 'Overview', scanner: 'Endpoint scanner', history: 'Scan history', methodology: 'Methodology' };
const badge = (value, label) => `<span class="badge ${colors[value] || ''}">${escapeHTML(label || value)}</span>`;
const date = value => value ? new Date(value).toLocaleString() : '—';
const endpoint = scan => `${scan.target.includes(':') ? `[${scan.target}]` : scan.target}:${scan.port}`;
let apiKey = '', page = 'overview', offset = 0, historyTotal = 0, activeScan = null, busy = false;
let accountsEnabled = false, signupEnabled = false, username = null, registering = false;
let googleLoginEnabled = false, passwordLoginEnabled = true;
let returnPage = 'overview';
let historyGeneration = 0, detailGeneration = 0, overviewGeneration = 0, toastTimer;

function setTheme(theme) {
  document.documentElement.dataset.theme = theme;
  const dark = theme === 'dark';
  $('theme-button').innerHTML = icon(dark ? 'sun' : 'moon');
  $('theme-button').setAttribute('aria-label', `Switch to ${dark ? 'light' : 'dark'} theme`);
  $('theme-button').title = `Switch to ${dark ? 'light' : 'dark'} theme`;
}
try { setTheme(localStorage.getItem('quantumshield-theme') === 'dark' ? 'dark' : 'light'); }
catch { setTheme('light'); }
$('theme-button').onclick = () => {
  const next = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
  setTheme(next);
  try { localStorage.setItem('quantumshield-theme', next); } catch { /* Theme still works without storage. */ }
};
function showError(error) {
  const message = error.message || String(error);
  if ($('detail-dialog').open) { showToast(message); return; }
  $('error').textContent = message;
  $('error').hidden = false;
}
function clearError() { $('error').hidden = true; }
function showToast(message) {
  clearTimeout(toastTimer);
  $('toast').textContent = message;
  $('toast').hidden = false;
  // A dialog is in the browser's top layer, so announce download feedback inside it too.
  const feedback = $('report-feedback');
  if (feedback) feedback.textContent = message;
  toastTimer = setTimeout(() => { $('toast').hidden = true; }, 6000);
}
async function api(path, options = {}) {
  const headers = {
    Accept: 'application/json',
    ...(options.body ? { 'Content-Type': 'application/json' } : {}),
    ...(apiKey ? { 'X-API-Key': apiKey } : {}),
    ...options.headers
  };
  const response = await fetch(path, { ...options, headers });
  if (!response.ok) {
    let body;
    try { body = await response.json(); } catch { body = {}; }
    const detail = Array.isArray(body.detail)
      ? body.detail.map(error => `${error.loc.slice(1).join('.')}: ${error.msg}`).join('; ')
      : body.detail;
    if (response.status === 401 && !path.startsWith('/api/auth/')) {
      if (accountsEnabled && (username || apiKey)) location.reload();
      else if (accountsEnabled) openAccount();
      else if (!$('key-dialog').open) $('key-dialog').showModal();
    }
    throw new Error(detail || `Request failed (${response.status}). Please try again.`);
  }
  return response;
}
async function json(path, options) { return (await api(path, options)).json(); }
function saveBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 30000);
  showToast(`Download requested: ${filename}`);
}
async function download(path, filename) { saveBlob(await (await api(path)).blob(), filename); }
function downloadJSON(value, filename) {
  saveBlob(new Blob([JSON.stringify(value, null, 2)], { type: 'application/json' }), filename);
}
async function navigate(next) {
  if (!pageNames[next]) next = 'overview';
  const needsAccount = accountsEnabled && !username && !apiKey;
  if (needsAccount && ['scanner', 'history'].includes(next)) {
    returnPage = next;
    openAccount();
    return;
  }
  page = next;
  clearError();
  document.querySelectorAll('.page').forEach(element => { element.hidden = element.id !== `page-${next}`; });
  document.querySelectorAll('nav [data-page]').forEach(element => {
    element.classList.toggle('active', element.dataset.page === next);
    if (element.dataset.page === next) element.setAttribute('aria-current', 'page');
    else element.removeAttribute('aria-current');
  });
  $('breadcrumb').textContent = pageNames[next];
  $('overview-data').hidden = needsAccount;
  history.replaceState(null, '', `#${next}`);
  try {
    if (next === 'overview' && !needsAccount) await loadOverview();
    if (next === 'history') await loadHistory();
  } catch (error) { showError(error); }
}
function empty(title, text, action = false) {
  return `<div class="empty"><div class="empty-icon">${icon('scan')}</div><strong>${escapeHTML(title)}</strong><p>${escapeHTML(text)}</p>${action ? `<button class="primary" data-page="scanner">${icon('plus')} Start your first scan</button>` : ''}</div>`;
}
function table(items) {
  if (!items.length) return empty('Your inventory starts here', 'Run your first assessment to understand the cryptography behind an endpoint.', true);
  const rows = items.map(scan => {
    const stamp = new Date(scan.scanned_at);
    const protocol = (scan.tls_version || 'Unknown').replace('TLSv', 'TLS ');
    const formattedDate = stamp.toLocaleDateString(undefined, {month: 'short', day: 'numeric', year: 'numeric'});
    const formattedTime = stamp.toLocaleTimeString(undefined, {hour: '2-digit', minute: '2-digit'});
    const readiness = scan.scan_error ? 'Scan failed' : labels[scan.quantum_status];
    const risk = scan.risk_score == null ? '<span class="muted">Unscored</span>' :
      `<div class="score-cell ${colors[scan.risk_level] || ''}">
        <strong>${scan.risk_score}</strong>
        <progress value="${scan.risk_score}" max="100" aria-label="Risk score ${scan.risk_score} of 100"></progress>
        ${scan.risk_level ? `<span class="endpoint-meta">${escapeHTML(scan.risk_level.toLowerCase())}</span>` : ''}
      </div>`;
    return `<tr role="row">
      <td role="cell" class="scan-host"><div class="endpoint-cell">
        <span class="endpoint-icon">${icon('globe')}</span>
        <div><button class="target-link" data-scan="${scan.id}">${escapeHTML(scan.target)}</button>
        <span class="endpoint-meta">Port ${scan.port} <span aria-hidden="true">·</span> ${escapeHTML(scan.cert_type)} certificate</span></div>
      </div></td>
      <td role="cell"><span class="scan-mobile-label">Protocol</span><span class="pill">${escapeHTML(protocol)}</span></td>
      <td role="cell"><span class="scan-mobile-label">Quantum readiness</span>${badge(scan.quantum_status, readiness)}</td>
      <td role="cell"><span class="scan-mobile-label">Risk score</span>${risk}</td>
      <td role="cell" class="date-cell"><span class="scan-mobile-label">Scanned</span>${escapeHTML(formattedDate)}<small>${escapeHTML(formattedTime)}</small></td>
      <td role="cell" class="scan-open"><button class="row-action" data-scan="${scan.id}" aria-label="Open scan ${scan.id}">${icon('arrow')}</button></td>
    </tr>`;
  }).join('');
  return `<div class="table-wrap" role="region" aria-label="Scan results" tabindex="0">
    <table class="scan-table" role="table" aria-label="Saved scans">
      <thead role="rowgroup"><tr role="row">${['Endpoint', 'Protocol', 'Quantum readiness', 'Risk score', 'Scanned'].map(label =>
        `<th role="columnheader" scope="col">${label}</th>`).join('')}<th role="columnheader" scope="col"><span class="sr-only">Actions</span></th></tr></thead>
      <tbody role="rowgroup">${rows}</tbody>
    </table>
  </div>`;
}
function readinessChart(stats) {
  const entries = [
    ['NOT_PQC_READY', 'Classical observed', '#ddac56', 'classical'],
    ['TRANSITIONAL', 'Partial PQC', '#7799ce', 'partial'],
    ['PQC_OBSERVED', 'PQC observed', '#369880', 'pqc'],
    ['UNKNOWN', 'Unknown', '#8294a3', 'unknown']
  ];
  const total = stats.total_scans;
  let start = 0;
  const circumference = 2 * Math.PI * 53;
  const rings = entries.map(([key, , color]) => {
    const count = stats.quantum_distribution[key] || 0;
    const length = total ? count / total * circumference : 0;
    const offset = -start;
    start += length;
    return count ? `<circle cx="72" cy="72" r="53" fill="none" stroke="${color}" stroke-width="14" stroke-dasharray="${length} ${circumference - length}" stroke-dashoffset="${offset}" transform="rotate(-90 72 72)"/>` : '';
  }).join('');
  return `<div class="readiness-content"><svg class="donut" viewBox="0 0 144 144" role="img" aria-label="Readiness distribution across ${total} assessments"><circle class="donut-track" cx="72" cy="72" r="53" fill="none" stroke-width="14"/>${rings}<text x="72" y="73" text-anchor="middle" class="donut-total">${total}</text><text x="72" y="92" text-anchor="middle" class="donut-caption">assessments</text></svg><div class="legend">${entries.map(([key, label, , name]) => `<div class="legend-row"><span class="legend-dot ${name}"></span><span>${label}</span><strong>${stats.quantum_distribution[key] || 0}</strong></div>`).join('')}</div></div>`;
}
function activityChart(trend) {
  const points = new Map(trend.map(day => [day.date, day.scans]));
  const today = new Date();
  const days = Array.from({ length: 30 }, (_, index) => {
    const day = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate() - 29 + index));
    const key = day.toISOString().slice(0, 10);
    return { key, count: points.get(key) || 0, label: day.toLocaleDateString(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' }) };
  });
  const max = Math.ceil(Math.max(4, ...days.map(day => day.count)) / 2) * 2;
  const total = days.reduce((sum, day) => sum + day.count, 0);
  const chart = days.map((day, index) => {
    const height = day.count / max * 112;
    return `<rect class="chart-bar" x="${39 + index * 15}" y="${139 - height}" width="8" height="${height}" rx="2"><title>${day.key}: ${day.count} scans</title></rect>`;
  }).join('');
  return `<div class="chart-summary"><strong>${total}</strong><span>assessments in the last 30 days</span></div><svg class="activity-chart" viewBox="0 0 500 170" role="img" aria-label="Daily scan volume, ${total} scans in the last 30 days">${[0, .5, 1].map(fraction => `<line class="chart-grid" x1="30" y1="${139 - fraction * 112}" x2="490" y2="${139 - fraction * 112}"/><text class="chart-label" x="19" y="${143 - fraction * 112}" text-anchor="end">${Math.round(max * fraction)}</text>`).join('')}${chart}<text class="chart-label" x="36" y="162">${escapeHTML(days[0].label)}</text><text class="chart-label" x="257" y="162" text-anchor="middle">${escapeHTML(days[14].label)}</text><text class="chart-label" x="482" y="162" text-anchor="end">Today</text></svg><div class="chart-caption"><span>● Scan volume</span><span>Daily totals · UTC</span></div>`;
}
async function loadOverview() {
  const generation = ++overviewGeneration;
  $('refresh-overview').disabled = true;
  try {
    const stats = await json('/api/dashboard/stats');
    if (generation !== overviewGeneration) return;
    $('stats').innerHTML = [
      ['Total assessments', stats.total_scans, 'All saved scans', 'layers', ''],
      ['Endpoints', stats.unique_targets, 'Distinct hosts and ports', 'globe', ''],
      ['High risk', stats.risk_distribution.HIGH, 'Assessments needing review', 'alert', 'red'],
      ['Average risk', stats.avg_risk_score ?? '—', 'Successful scans only', 'activity', '', stats.avg_risk_score == null ? '' : '/100']
    ].map(([title, value, note, glyph, color, suffix]) => `<div class="stat"><div class="stat-head"><span class="stat-label">${title}</span><span class="stat-icon ${color}">${icon(glyph)}</span></div><div class="stat-number ${color}">${value}${suffix ? `<small>${suffix}</small>` : ''}</div><div class="stat-foot">${note}</div></div>`).join('');
    $('readiness').innerHTML = readinessChart(stats);
    $('trend').innerHTML = activityChart(stats.trend);
    $('risk-summary').innerHTML = [
      ['Certificate alerts', stats.invalid_certificates, 'Failed trust or validity checks', 'shield', 'red'],
      ['Renewal watch', stats.expiring_certificates, 'Expired or due within 30 days', 'clock', 'amber'],
      ['Failed scans', stats.failed_scans, 'No risk score assigned', 'info', '']
    ].map(([label, count, help, glyph, color]) => `<div class="attention-item"><span class="attention-icon ${count ? color : ''}">${icon(glyph)}</span><div class="attention-copy"><strong>${label}</strong><span>${help}</span></div><strong class="attention-count ${count ? color : ''}">${count}</strong></div>`).join('');
    $('recent').innerHTML = table(stats.recent_scans);
    $('updated-at').textContent = `Updated ${new Date().toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })}`;
  } finally { if (generation === overviewGeneration) $('refresh-overview').disabled = false; }
}
$('refresh-overview').onclick = () => { clearError(); loadOverview().catch(showError); };
function historyParams() {
  return new URLSearchParams({ target: $('search').value.trim(), risk: $('risk-filter').value, status: $('status-filter').value });
}
async function loadHistory() {
  const generation = ++historyGeneration;
  $('history').innerHTML = '<div class="loading">Loading assessments…</div>';
  const params = historyParams();
  params.set('skip', offset);
  params.set('limit', 25);
  const result = await json(`/api/scan/?${params}`);
  if (generation !== historyGeneration) return;
  historyTotal = result.total;
  $('history').innerHTML = result.items.length ? table(result.items) : empty('No matching assessments', 'Try another filter, or start a new scan.');
  $('page-count').textContent = result.total ? `Showing ${offset + 1}–${Math.min(offset + 25, result.total)} of ${result.total}` : 'No results';
  $('prev').disabled = offset === 0;
  $('next').disabled = offset + 25 >= result.total;
}
function targetList() { return [...new Set($('targets').value.split(/\r?\n/).map(value => value.trim()).filter(Boolean))]; }

function parseWebsite(value) {
  const input = value.trim();
  if (!input.includes('://')) return { host: input, port: null };
  let url;
  try { url = new URL(input); }
  catch { throw new Error('Enter a valid HTTPS URL or hostname.'); }
  if (url.protocol !== 'https:' || url.username || url.password || !url.hostname) {
    throw new Error('Use an HTTPS address without a username or password.');
  }
  return { host: url.hostname, port: Number(url.port || 443) };
}

async function prepareScan(event) {
  event.preventDefault();
  const feedback = $('quick-error');
  feedback.hidden = true;
  try {
    const target = parseWebsite($('quick-target').value);
    if (!target.host || /\s/.test(target.host)) throw new Error('Enter one website address to get started.');
    if (busy) throw new Error('A scan is already running. Open Endpoint scanner to view its progress.');
    $('targets').value = target.host;
    $('port').value = target.port || 443;
    $('targets').dispatchEvent(new Event('input'));
    await navigate('scanner');
    if (page === 'scanner') $('scan-button').focus();
  } catch (error) {
    feedback.textContent = error.message;
    feedback.hidden = false;
  }
}

$('quick-scan').addEventListener('submit', prepareScan);
$('targets').addEventListener('input', () => {
  const count = targetList().length;
  $('target-count').textContent = `${count} / 10`;
  $('target-count').classList.toggle('red', count > 10);
});
$('scan-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (busy) return;
  clearError();
  const port = Number($('port').value);
  let targets;
  try {
    const addresses = targetList().map(parseWebsite);
    if (addresses.some(target => target.port !== null && target.port !== port)) {
      $('port').closest('details').open = true;
      throw new Error('Use the same port in the website URLs and connection settings, or enter only hostnames.');
    }
    targets = [...new Set(addresses.map(target => target.host))];
    if (!targets.length || targets.length > 10) throw new Error('Enter between 1 and 10 distinct websites.');
  } catch (error) {
    showError(error);
    return;
  }
  busy = true;
  $('scan-button').disabled = true;
  $('scan-button').innerHTML = '<span class="spinner" aria-hidden="true"></span> Assessing endpoints…';
  $('targets').disabled = true;
  $('port').disabled = true;
  $('batch-results').replaceChildren();
  let successful = 0;
  let saved;
  try {
    for (let index = 0; index < targets.length; index++) {
      $('scan-progress').innerHTML = `Assessing ${index + 1} of ${targets.length}: <strong>${escapeHTML(targets[index])}</strong><progress aria-label="Batch progress" value="${index}" max="${targets.length}"></progress>`;
      try {
        const result = await json('/api/scan/', { method: 'POST', body: JSON.stringify({ target: targets[index], port }) });
        saved = result;
        if (!result.scan_error) successful++;
        $('batch-results').insertAdjacentHTML('beforeend', `<div class="batch-row"><strong>${escapeHTML(result.target)}</strong>${badge(result.quantum_status, result.scan_error ? 'Scan failed' : labels[result.quantum_status])}<button class="text-button" data-scan="${result.id}">View report ${icon('arrow')}</button></div>`);
      } catch (error) {
        $('batch-results').insertAdjacentHTML('beforeend', `<div class="batch-row"><strong>${escapeHTML(targets[index])}</strong><span class="batch-failure">${escapeHTML(error.message)}</span></div>`);
      }
    }
    $('scan-progress').innerHTML = `${icon('check')} Finished · ${successful} completed, ${targets.length - successful} failed or rejected.`;
  } finally {
    busy = false;
    $('scan-button').disabled = false;
    $('scan-button').innerHTML = `${icon('scan')} Run scan`;
    $('targets').disabled = false;
    $('port').disabled = false;
  }
  if (targets.length === 1 && saved && page === 'scanner' && !$('key-dialog').open && !$('account-dialog').open) {
    try { await openScan(saved.id); }
    catch (error) { showError(error); }
  }
});
function detailFields(fields) {
  return `<div class="detail-grid">${fields.map(([label, value]) => `<div class="detail-item"><small>${label}</small><span>${escapeHTML(value)}</span></div>`).join('')}</div>`;
}
function reportTab(name, focus = false) {
  document.querySelectorAll('[data-report-tab]').forEach(button => {
    const selected = button.dataset.reportTab === name;
    button.setAttribute('aria-selected', String(selected));
    button.tabIndex = selected ? 0 : -1;
    if (selected && focus) button.focus();
  });
  document.querySelectorAll('.report-pane').forEach(pane => { pane.hidden = pane.id !== `report-${name}`; });
}
async function openScan(id) {
  const generation = ++detailGeneration;
  activeScan = null;
  $('detail-title').textContent = `Assessment #${id}`;
  $('detail-content').innerHTML = '<div class="loading">Loading the evidence…</div>';
  if (!$('detail-dialog').open) $('detail-dialog').showModal();
  const [scan, comparison] = await Promise.all([json(`/api/scan/${id}`), json(`/api/scan/${id}/compare`)]);
  if (generation !== detailGeneration) return;
  activeScan = scan;
  $('detail-title').textContent = endpoint(scan);
  const explanation = explainScan(scan);
  const fields = [
    ['TLS protocol', scan.tls_version], ['Cipher suite', scan.cipher_suite], ['Key exchange', scan.key_exchange],
    ['Key exchange evidence', ({ negotiated_group: 'Read directly from the connection', cipher_metadata: 'TLS library cipher metadata' })[scan.key_exchange_source] || 'Unavailable'],
    ['TLS library', scan.tls_library],
    ['Certificate signature', scan.signature_alg], ['Public key', scan.key_size ? `${scan.cert_type} · ${scan.key_size} bits` : scan.cert_type],
    ['Certificate verification', scan.scan_error ? 'Not completed' : scan.cert_valid ? 'Trusted' : 'Failed'],
    ['Certificate expires', scan.cert_expiry === 'UNKNOWN' ? 'Unknown' : date(scan.cert_expiry)],
    ['Days until expiry', scan.days_until_expiry], ['Resolved IP', scan.resolved_ip],
    ['Future decryption of recorded traffic', scan.hndl_exposure], ['Assessed at', date(scan.scanned_at)], ['Scan duration', `${scan.duration_ms} ms`]
  ];
  const findings = scan.score_breakdown?.length ? scan.score_breakdown : (scan.findings || []).map(reason => ({ reason, points: null }));
  const changes = comparison.previous_scan_id
    ? (comparison.changes.length ? comparison.changes.map(change => `<div class="finding"><div><strong>${escapeHTML(change.field.replaceAll('_', ' '))}</strong><br>${escapeHTML(change.before)} → ${escapeHTML(change.after)}</div></div>`).join('') : '<p class="note">No changes in the compared fields.</p>')
    : '<p class="note">This is the first assessment of this endpoint. Scan it again to compare changes.</p>';
  const exportCards = [
    ['layers', 'Cryptographic inventory', 'CycloneDX 1.6 CBOM with observed algorithms and assessment properties.', 'cbom', 'Download CBOM'],
    ['file', 'Readable summary', 'A plain-text report you can read, print, or share.', 'summary', 'Download summary'],
    ['file', 'Full assessment', 'Every observation, finding, recommendation and saved artifact in JSON.', 'report', 'Download report'],
    ['check', 'Assessment receipt', 'An unsigned record with a content checksum. Not a compliance certificate.', 'receipt', 'Download receipt'],
    ['shield', 'Status badge', 'A portable SVG showing the assessment status and its scope.', 'badge', 'Download badge']
  ];
  $('detail-content').innerHTML = `
    <div class="report-summary"><span>Assessment #${scan.id} · ${escapeHTML(date(scan.scanned_at))}</span></div>
    <div class="report-tabs" role="tablist" aria-label="Assessment sections">${['overview', 'findings', 'changes', 'exports'].map(name => `<button id="tab-${name}" role="tab" aria-controls="report-${name}" data-report-tab="${name}" aria-selected="${name === 'overview'}" tabindex="${name === 'overview' ? 0 : -1}">${({ overview: 'Summary', findings: 'Technical details', changes: 'Changes', exports: 'Exports' })[name]}</button>`).join('')}</div>
    <div class="report-pane" id="report-overview" role="tabpanel" aria-labelledby="tab-overview">
      <div class="plain-result ${explanation.tone}">
        <span class="plain-result-icon">${icon(explanation.tone === 'verified' ? 'shield' : 'alert')}</span>
        <div><h3>${escapeHTML(explanation.headline)}</h3><p>${escapeHTML(explanation.description)}</p></div>
      </div>
      <div class="report-guidance">
        <section>
          <h3>What to do next</h3>
          <ol class="plain-actions">${explanation.actions.map(action => `<li>${escapeHTML(action)}</li>`).join('')}</ol>
        </section>
        <section class="report-precaution">
          <h3>Precautions for visitors</h3>
          <p>${escapeHTML(explanation.precaution)}</p>
        </section>
      </div>
      <h3>What we checked</h3>
      <dl class="plain-checks">${explanation.checks.map(([label, value, meaning]) => `<div><dt>${escapeHTML(label)}</dt><dd><strong>${escapeHTML(value)}</strong><p>${escapeHTML(meaning)}</p></dd></div>`).join('')}</dl>
      <div class="callout">${icon('info')}<div><strong>What this scan covers</strong><br>${escapeHTML(explanation.scope)}${scan.resolved_ip ? `<br>Server address: ${escapeHTML(scan.resolved_ip)}` : ''}</div></div>
    </div>
    <div class="report-pane" id="report-findings" role="tabpanel" aria-labelledby="tab-findings" hidden>
      <h3>Connection evidence</h3><p class="note">Scoring policy ${escapeHTML(scan.policy_version)}</p>
      ${scan.scan_error ? `<div class="finding critical">${escapeHTML(scan.scan_error)}</div>` : ''}
      ${scan.verification_error ? `<div class="finding critical">${escapeHTML(scan.verification_error)}</div>` : ''}
      ${detailFields(fields)}
      <div class="callout">${icon('info')}<div>${(scan.evidence_notes || []).map(escapeHTML).join('<br>') || 'No completed handshake evidence is available.'}</div></div>
      <details><summary>Certificate identity & fingerprint</summary><div class="identity-grid">${[['Subject', scan.cert_subject], ['Issuer', scan.cert_issuer], ['Subject alternative names', (scan.subject_alt_names || []).join(', ')], ['SHA-256 fingerprint', scan.certificate_sha256]].map(([key, value]) => `<div><small>${key}</small><code>${escapeHTML(value)}</code></div>`).join('')}</div></details>
      <div class="report-score"><strong>${scan.risk_score ?? '—'}<small>${scan.risk_score == null ? '' : '/100'}</small></strong><p><strong>Review-priority score</strong>A transparent heuristic, not a probability of compromise.</p></div>
      <h3>Scoring factors</h3>${findings.map(finding => `<div class="finding ${finding.reason.startsWith('CRITICAL') || finding.reason.startsWith('FAIL') ? 'critical' : finding.reason.startsWith('PASS') ? 'pass' : 'warning'}">${finding.points == null ? '' : `<strong>+${finding.points}</strong>`}<span>${escapeHTML(finding.reason)}</span></div>`).join('')}
      <p class="note">Factors are added and capped at 100. Missing evidence adds uncertainty; it does not establish a vulnerability.</p>
      <h3>Recommended actions</h3>${(scan.remediation || []).map((action, index) => `<div class="finding"><strong>${String(index + 1).padStart(2, '0')}</strong><span>${escapeHTML(action)}</span></div>`).join('') || '<p class="note">Review the evidence limits before drawing conclusions.</p>'}
    </div>
    <div class="report-pane" id="report-changes" role="tabpanel" aria-labelledby="tab-changes" hidden><h3>${comparison.previous_scan_id ? `Compared with assessment #${comparison.previous_scan_id}` : 'Your comparison baseline'}</h3>${comparison.policy_changed ? '<div class="callout">These assessments used different scoring policies. Score changes cannot be attributed only to the endpoint.</div>' : ''}${changes}</div>
    <div class="report-pane" id="report-exports" role="tabpanel" aria-labelledby="tab-exports" hidden><div class="export-grid">${exportCards.map(([glyph, title, description, kind, action]) => `<div class="export-card">${icon(glyph)}<h3>${title}</h3><p>${description}</p><button data-download="${kind}">${icon('download')}${action}</button></div>`).join('')}</div><details><summary>Preview CycloneDX CBOM</summary><pre>${escapeHTML(JSON.stringify(scan.cbom, null, 2))}</pre></details><p id="report-feedback" class="note" role="status" aria-live="polite"></p></div>
    <div class="actions"><button class="primary" id="rescan">${icon('refresh')} Scan again</button><button data-download="summary">${icon('download')} Download summary</button><button id="delete-scan" class="danger">${icon('trash')} Delete</button></div>`;
}
document.addEventListener('click', async event => {
  const nav = event.target.closest('[data-page]');
  if (nav) { await navigate(nav.dataset.page); return; }
  const view = event.target.closest('[data-scan]');
  if (view) {
    try { await openScan(Number(view.dataset.scan)); }
    catch (error) { $('detail-content').innerHTML = `<div class="report-pane"><div class="finding critical">${escapeHTML(error.message)}</div></div>`; }
    return;
  }
  const tabButton = event.target.closest('[data-report-tab]');
  if (tabButton) { reportTab(tabButton.dataset.reportTab); return; }
  const downloadButton = event.target.closest('[data-download]');
  if (downloadButton && activeScan) {
    downloadButton.disabled = true;
    try {
      const id = activeScan.id, kind = downloadButton.dataset.download;
      if (kind === 'cbom') await download(`/api/cbom/${id}/export`, `cbom-${id}.json`);
      if (kind === 'receipt') await download(`/api/certificates/${id}`, `receipt-${id}.json`);
      if (kind === 'badge') await download(`/api/certificates/${id}/badge`, `assessment-${id}.svg`);
      if (kind === 'report') downloadJSON(activeScan, `scan-${id}.json`);
      if (kind === 'summary') {
        const report = explainScan(activeScan);
        const lines = [
          'QuantumShield website connection report', endpoint(activeScan),
          `Assessed at ${date(activeScan.scanned_at)}`,
          ...(activeScan.resolved_ip ? [`Server address: ${activeScan.resolved_ip}`] : []), '',
          report.headline, report.description, '', 'What we checked',
          ...report.checks.map(([label, value, meaning]) => `${label}: ${value}\n  ${meaning}`),
          '', 'What to do next', ...report.actions.map((action, index) => `${index + 1}. ${action}`),
          '', 'Precautions for visitors', report.precaution,
          '', 'What this scan covers', report.scope, ''
        ];
        saveBlob(new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' }), `scan-${id}-summary.txt`);
      }
    } catch (error) { showError(error); }
    finally { downloadButton.disabled = false; }
    return;
  }
  if (event.target.closest('#rescan') && activeScan) {
    $('targets').value = activeScan.target;
    $('target-count').textContent = '1 / 10';
    $('port').value = activeScan.port;
    $('detail-dialog').close();
    await navigate('scanner');
    $('targets').focus();
    return;
  }
  if (event.target.closest('#delete-scan') && activeScan) {
    if (!confirm(`Permanently delete assessment #${activeScan.id} and its saved artifacts?`)) return;
    try {
      await json(`/api/scan/${activeScan.id}`, { method: 'DELETE' });
      $('detail-dialog').close(); offset = 0; await navigate(page); showToast('Assessment deleted.');
    } catch (error) { showError(error); }
  }
});
document.addEventListener('keydown', event => {
  const selected = event.target.closest('[data-report-tab]');
  if (!selected || !['ArrowLeft', 'ArrowRight', 'Home', 'End'].includes(event.key)) return;
  event.preventDefault();
  const tabs = [...document.querySelectorAll('[data-report-tab]')];
  let index = tabs.indexOf(selected);
  if (event.key === 'ArrowRight') index = (index + 1) % tabs.length;
  if (event.key === 'ArrowLeft') index = (index + tabs.length - 1) % tabs.length;
  if (event.key === 'Home') index = 0;
  if (event.key === 'End') index = tabs.length - 1;
  reportTab(tabs[index].dataset.reportTab, true);
});
$('close-dialog').onclick = () => $('detail-dialog').close();
$('detail-dialog').addEventListener('close', () => { detailGeneration++; });
$('detail-dialog').addEventListener('click', event => {
  if (event.target !== $('detail-dialog')) return;
  const rect = $('detail-dialog').getBoundingClientRect();
  if (event.clientX < rect.left || event.clientX > rect.right || event.clientY < rect.top || event.clientY > rect.bottom) $('detail-dialog').close();
});
$('filter-form').onsubmit = event => { event.preventDefault(); offset = 0; loadHistory().catch(showError); };
$('reset-filters').onclick = () => { $('filter-form').reset(); offset = 0; clearError(); loadHistory().catch(showError); };
$('prev').onclick = () => { offset = Math.max(0, offset - 25); loadHistory().catch(showError); };
$('next').onclick = () => { if (offset + 25 < historyTotal) { offset += 25; loadHistory().catch(showError); } };
$('export-csv').onclick = () => download(`/api/scan/export.csv?${historyParams()}`, 'quantumshield-scans.csv').catch(showError);
$('key-button').onclick = () => $('key-dialog').showModal();
$('cancel-key').onclick = () => $('key-dialog').close();
$('key-form').onsubmit = async event => {
  event.preventDefault();
  apiKey = $('api-key').value;
  $('api-key').value = '';
  $('key-dialog').close();
  if ($('account-dialog').open) $('account-dialog').close();
  updateAccountButton();
  await navigate(returnPage);
};

function updateAccountButton() {
  $('account-button').hidden = !accountsEnabled;
  $('account-button').textContent = username || apiKey ? 'Sign out' : 'Sign in';
  $('account-name').textContent = apiKey ? 'Admin' : username || '';
  $('account-name').hidden = !accountsEnabled || !(username || apiKey);
}

function setAccountMode(create) {
  registering = create;
  $('account-title').textContent = create ? 'Create a QuantumShield account' : 'Sign in to QuantumShield';
  $('account-submit').textContent = create ? 'Create account' : 'Sign in';
  $('account-mode').textContent = create ? 'Already have an account? Sign in' : 'Create an account';
  $('account-password').autocomplete = create ? 'new-password' : 'current-password';
  $('account-password').minLength = create ? 15 : 1;
  $('account-password-note').hidden = !create;
  $('account-error').hidden = true;
}

function openAccount() {
  if ($('account-dialog').open) return;
  setAccountMode(false);
  $('google-signin').hidden = !googleLoginEnabled;
  $('password-signin').hidden = !passwordLoginEnabled;
  $('account-mode').hidden = !signupEnabled;
  $('account-dialog').showModal();
}

$('close-account').onclick = () => $('account-dialog').close();
$('account-dialog').addEventListener('close', () => { $('account-password').value = ''; });
$('account-mode').onclick = () => setAccountMode(!registering);
$('google-signin').onclick = async () => {
  const button = $('google-signin');
  button.disabled = true;
  $('account-error').hidden = true;
  try {
    const result = await json('/api/auth/google/start', {method: 'POST', body: '{}'});
    location.assign(result.authorization_url);
  } catch (error) {
    $('account-error').textContent = error.message;
    $('account-error').hidden = false;
    button.disabled = false;
  }
};
$('account-button').onclick = async () => {
  if (!username && !apiKey) {
    returnPage = page;
    openAccount();
    return;
  }
  try {
    if (username) await json('/api/auth/logout', { method: 'POST' });
    location.assign('/');
  } catch (error) {
    showError(error);
  }
};
$('account-form').onsubmit = async event => {
  event.preventDefault();
  if ($('account-submit').disabled) return;
  $('account-submit').disabled = true;
  $('account-mode').disabled = true;
  $('account-error').hidden = true;
  try {
    const result = await json(registering ? '/api/auth/register' : '/api/auth/login', {
      method: 'POST',
      body: JSON.stringify({ username: $('account-username').value.trim(), password: $('account-password').value })
    });
    username = result.username;
    apiKey = '';
    $('account-dialog').close();
    updateAccountButton();
    await navigate(returnPage);
  } catch (error) {
    $('account-error').textContent = error.message;
    $('account-error').hidden = false;
  } finally {
    $('account-password').value = '';
    $('account-submit').disabled = false;
    $('account-mode').disabled = false;
  }
};
document.querySelector('.skip-link').addEventListener('click', event => {
  event.preventDefault();
  $('main-content').focus();
  $('main-content').scrollIntoView();
});
window.addEventListener('hashchange', () => navigate(location.hash.slice(1)));
(async () => {
  try {
    const response = await fetch('/health');
    if (!response.ok) throw new Error('The server is unavailable. Check that QuantumShield is running.');
    const health = await response.json();
    $('connection').textContent = health.status === 'ok' ? 'System online' : 'Unavailable';
    $('connection-status').classList.toggle('offline', health.status !== 'ok');
    $('key-button').hidden = !health.api_key_required;
    accountsEnabled = health.accounts_enabled;
    signupEnabled = health.signup_enabled;
    googleLoginEnabled = health.google_login_enabled;
    passwordLoginEnabled = health.password_login_enabled !== false;
    if (accountsEnabled) {
      username = (await json('/api/auth/me')).username;
      updateAccountButton();
      const initialPage = location.hash.slice(1) || 'overview';
      if (!username && ['scanner', 'history'].includes(initialPage)) await navigate('overview');
      await navigate(initialPage);
      const signInError = new URLSearchParams(location.search).get('signin');
      const errors = new Map([
        ['expired', 'This sign-in request expired. Choose Continue with Google to start again.'],
        ['cancelled', 'Google sign-in was cancelled. You can try again.'],
        ['failed', 'Google sign-in could not be verified. Please try again.'],
        ['closed', 'New accounts are closed. Existing accounts can still sign in.']
      ]);
      if (errors.has(signInError)) {
        history.replaceState(null, '', location.pathname + location.hash);
        openAccount();
        $('account-error').textContent = errors.get(signInError);
        $('account-error').hidden = false;
      }
    } else if (health.api_key_required) $('key-dialog').showModal();
    else await navigate(location.hash.slice(1) || 'overview');
  } catch (error) {
    $('connection').textContent = 'Offline'; $('connection-status').classList.add('offline'); showError(error);
  }
})();
