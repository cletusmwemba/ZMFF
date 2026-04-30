let currentCaseReport = null;
let currentCasePreviewId = null;
let currentJob = null;

function setScanTab(tabName) {
  const buttons = document.querySelectorAll('[data-scan-tab]');
  const panes = document.querySelectorAll('[data-scan-pane]');
  buttons.forEach((button) => {
    button.classList.toggle('active', button.getAttribute('data-scan-tab') === tabName);
  });
  panes.forEach((pane) => {
    pane.classList.toggle('active', pane.getAttribute('data-scan-pane') === tabName);
  });
}

function toggleMenu(menuId) {
  const menu = document.getElementById(menuId);
  if (!menu) return;
  menu.classList.toggle('open');
}

function getCsrfToken() {
  const meta = document.querySelector('meta[name="csrf-token"]');
  return meta ? meta.getAttribute('content') || '' : '';
}

function csrfFetch(url, options) {
  const next = options || {};
  const headers = new Headers(next.headers || {});
  const token = getCsrfToken();
  if (token) {
    headers.set('X-CSRF-Token', token);
  }
  next.headers = headers;
  return fetch(url, next);
}

async function runScan() {
  const btn = document.getElementById('scanBtn');
  const box = document.getElementById('resultBox');
  const target = document.getElementById('target').value;
  const body = new FormData();
  body.append('target', target);
  body.append('mode', 'static');

  showProgressPanel();
  updateProgressUI(0, 'Starting scan...', '');
  box.innerHTML = '';
  btn.disabled = true;
  btn.textContent = 'Scanning...';
  currentJob = { type: 'scan', id: null, pending: true };
  setJobControls(false, 'scan');

  try {
    const r = await csrfFetch('/scan/start', { method: 'POST', body });
    const start = await safeJson(r);
    if (!r.ok || !start.ok || !start.scan_id) {
      throw new Error((start && start.message) || 'Could not start scan.');
    }
    currentJob = { type: 'scan', id: start.scan_id, pending: false };
    setJobControls(true, 'scan');

    const finalState = await pollProgress(start.scan_id);
    const findings = Number(finalState.findings_count || 0);
    box.innerHTML = '<div class="flash"><b>Scan complete:</b> ' + start.scan_id +
      '<br><span class="small">Findings: ' + findings + '</span></div>';
    if (finalState.report_html) {
      box.innerHTML += '<div class="flash"><a class="btn" href="' + finalState.report_html + '">Open HTML report</a> ' +
        '<a class="btn secondary" href="' + finalState.report_xlsx + '">Download Excel</a> ' +
        '<button type="button" class="btn secondary" onclick="deleteReport(\'' + escapeJs(start.scan_id) + '\')">Delete Report</button> ' +
        '<button type="button" class="btn secondary" onclick="deleteScan(\'' + escapeJs(start.scan_id) + '\')">Delete Scan</button></div>';
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Scan failed.';
    updateProgressUI(1, 'Scan failed.', msg);
    box.innerHTML = '<div class="flash"><b>Scan error:</b> ' + msg + '</div>';
  } finally {
    currentJob = null;
    setJobControls(false, '');
    btn.disabled = false;
    btn.textContent = 'Scan Target';
  }
}

function useDemoReferenceSet(target) {
  const input = document.getElementById('target');
  if (input) input.value = target;
  setScanTab('manual');
}

async function runTriage(mode) {
  const box = document.getElementById('resultBox');
  const quickBtn = document.getElementById('quickTriageBtn');
  const fullBtn = document.getElementById('fullTriageBtn');
  const caseName = (document.getElementById('triageCaseName') || {}).value || 'triage_case';
  const examiner = (document.getElementById('triageExaminer') || {}).value || '';
  const daysInput = (document.getElementById('triageDays') || {}).value || '30';
  const days = mode === 'quick' ? '7' : daysInput;
  const directories = (document.getElementById('triageDirs') || {}).value || '';
  const exclusions = (document.getElementById('triageExclusions') || {}).value || '';
  const quarantine = ((document.getElementById('triageQuarantine') || {}).value || 'false') === 'true';
  const checkSignatures = ((document.getElementById('triageCheckSignatures') || {}).value || 'false') === 'true';

  const body = new FormData();
  body.append('mode', mode);
  body.append('case_name', caseName);
  body.append('examiner', examiner);
  body.append('days', days);
  body.append('directories', directories);
  body.append('exclusions', exclusions);
  body.append('quarantine', quarantine ? 'true' : 'false');
  body.append('check_signatures', checkSignatures ? 'true' : 'false');

  showProgressPanel();
  updateProgressUI(0, 'Starting triage...', '');
  quickBtn.disabled = true;
  fullBtn.disabled = true;
  box.innerHTML = '';
  currentJob = { type: 'triage', id: null, pending: true };
  setJobControls(false, 'triage');

  try {
    const r = await csrfFetch('/triage/start', { method: 'POST', body });
    const start = await safeJson(r);
    if (!r.ok || !start.ok || !start.triage_id) {
      throw new Error((start && start.message) || 'Could not start triage.');
    }
    currentJob = { type: 'triage', id: start.triage_id, pending: false };
    setJobControls(true, 'triage');

    const finalState = await pollTriageProgress(start.triage_id);
    const summary = finalState.summary || {};
    box.innerHTML = '<div class="flash"><b>Triage complete:</b> ' + start.triage_id +
      '<br><span class="small">Case: ' + (finalState.case_id || '') +
      ' | Findings: ' + Number(summary.scored_findings || 0) +
      ' | High risk: ' + Number(summary.high_risk || 0) + '</span></div>';

    if (finalState.case_id) {
      await refreshCases();
      if (window.location.pathname === '/reports') {
        await openCaseReport(finalState.case_id);
      } else {
        openCaseFromWorkspace(finalState.case_id);
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Triage failed.';
    updateProgressUI(1, 'Triage failed.', msg);
    box.innerHTML = '<div class="flash"><b>Triage error:</b> ' + msg + '</div>';
  } finally {
    currentJob = null;
    setJobControls(false, '');
    quickBtn.disabled = false;
    fullBtn.disabled = false;
  }
}

async function pollProgress(scanId) {
  let inFlight = false;
  return new Promise((resolve, reject) => {
    const timer = setInterval(async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const r = await fetch('/scan/progress/' + encodeURIComponent(scanId));
        const state = await safeJson(r);
        if (!r.ok) {
          throw new Error((state && state.message) || 'Failed to read progress.');
        }

        updateProgressUI(state.progress || 0, state.status || 'running', state.current_file || '');

        if (state.done) {
          clearInterval(timer);
          if ((state.status || '').toLowerCase().startsWith('error:')) {
            reject(new Error(state.status));
            return;
          }
          if ((state.status || '').toLowerCase().indexOf('canceled') !== -1) {
            reject(new Error(state.status));
            return;
          }
          resolve(state);
        }
      } catch (err) {
        clearInterval(timer);
        reject(err);
      } finally {
        inFlight = false;
      }
    }, 350);
  });
}

async function pollTriageProgress(triageId) {
  let inFlight = false;
  return new Promise((resolve, reject) => {
    const timer = setInterval(async () => {
      if (inFlight) return;
      inFlight = true;
      try {
        const r = await fetch('/triage/progress/' + encodeURIComponent(triageId));
        const state = await safeJson(r);
        if (!r.ok) {
          throw new Error((state && state.message) || 'Failed to read triage progress.');
        }

        updateProgressUI(state.progress || 0, state.status || 'running', '');
        if (state.done) {
          clearInterval(timer);
          if ((state.status || '').toLowerCase().startsWith('error:')) {
            reject(new Error(state.status));
            return;
          }
          if ((state.status || '').toLowerCase().indexOf('canceled') !== -1) {
            reject(new Error(state.status));
            return;
          }
          resolve(state);
        }
      } catch (err) {
        clearInterval(timer);
        reject(err);
      } finally {
        inFlight = false;
      }
    }, 500);
  });
}

function showProgressPanel() {
  const panel = document.getElementById('progressPanel');
  if (panel) panel.style.display = 'block';
}

function updateProgressUI(progress, status, currentFile) {
  const pct = Math.max(0, Math.min(100, Math.round((Number(progress) || 0) * 100)));
  const pctEl = document.getElementById('progressPct');
  const bar = document.getElementById('progressBar');
  const text = document.getElementById('progressText');

  if (pctEl) pctEl.textContent = pct + '%';
  if (bar) bar.style.width = pct + '%';
  if (text) {
    if (currentFile) {
      text.textContent = 'Reading: ' + currentFile;
      return;
    }
    text.textContent = status || 'Running...';
  }
}

function currentCaseId() {
  const caseInfo = ((currentCaseReport || {}).case) || {};
  return String(caseInfo.id || '').trim();
}

function setJobControls(active, kind) {
  const stopBtn = document.getElementById('stopScanBtn');
  const progressStopBtn = document.getElementById('progressStopBtn');
  const label = kind === 'triage' ? 'Stop Current Triage' : 'Stop Current Scan';
  if (stopBtn) {
    stopBtn.disabled = !active;
    stopBtn.textContent = active ? label : 'Stop Current Scan';
  }
  if (progressStopBtn) {
    progressStopBtn.disabled = !active;
  }
}

async function stopCurrentJob() {
  const box = document.getElementById('resultBox');
  if (!currentJob) {
    if (box) {
      box.innerHTML = '<div class="flash"><b>Cancel:</b> There is no active job to stop.</div>';
    }
    return;
  }
  if (!currentJob.id) {
    if (box) {
      box.innerHTML = '<div class="flash"><b>Cancel:</b> Job is still starting. Try again in a moment.</div>';
    }
    return;
  }
  const route = currentJob.type === 'triage' ? '/triage/stop/' : '/scan/stop/';
  try {
    setJobControls(false, currentJob.type);
    const r = await csrfFetch(route + encodeURIComponent(currentJob.id), { method: 'POST' });
    const data = await safeJson(r);
    if (!r.ok || !data.ok) {
      throw new Error((data && data.message) || 'Cancel failed.');
    }
    updateProgressUI(0, 'Cancel requested...', '');
    if (box) {
      box.innerHTML = '<div class="flash"><b>Cancel requested:</b> ' + escapeHtml(currentJob.id) + '</div>';
    }
  } catch (err) {
    setJobControls(true, currentJob.type);
    if (box) {
      box.innerHTML = '<div class="flash"><b>Cancel error:</b> ' +
        escapeHtml(err instanceof Error ? err.message : 'Cancel failed.') + '</div>';
    }
  }
}

async function refreshCases() {
  const table = document.getElementById('casesTable');
  if (!table) return;
  const tbody = table.querySelector('tbody');
  if (!tbody) return;

  try {
    const r = await fetch('/cases');
    const data = await safeJson(r);
    if (!r.ok || !data.ok) {
      throw new Error((data && data.message) || 'Failed to load cases.');
    }
    const rows = data.cases || [];
    if (!rows.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="small">No cases yet.</td></tr>';
      return;
    }
    tbody.innerHTML = rows.map((c) => {
      const summary = c.summary || {};
      return '<tr>' +
        '<td class="small">' + escapeHtml(c.created_at || '') + '</td>' +
        '<td><b>' + escapeHtml(c.case_id || '') + '</b><br/><span class="small">' + escapeHtml(c.name || '') + '</span></td>' +
        '<td class="small">' + escapeHtml(c.examiner || '') + '</td>' +
        '<td>' + Number(summary.high_risk || 0) + '</td>' +
        '<td>' + Number(summary.scored_findings || 0) + '</td>' +
        '<td><div class="action-row">' +
        '<button class="btn secondary" type="button" onclick="openCaseFromWorkspace(\'' + escapeJs(c.case_id || '') + '\')">Open</button>' +
        '<button class="btn secondary" type="button" onclick="deleteCase(\'' + escapeJs(c.case_id || '') + '\')">Delete</button>' +
        '</div></td>' +
        '</tr>';
    }).join('');
    filterCasesTable();
  } catch (_) {
    tbody.innerHTML = '<tr><td colspan="6" class="small">Failed to load cases.</td></tr>';
  }
}

function filterCasesTable() {
  const table = document.getElementById('casesTable');
  const search = document.getElementById('caseSearch');
  if (!table || !search) return;
  const riskFilter = document.getElementById('caseRiskFilter');

  const query = String(search.value || '').trim().toLowerCase();
  const rows = Array.from(table.querySelectorAll('tbody tr'));
  let visible = 0;

  rows.forEach((row) => {
    if (row.querySelector('td[colspan]')) {
      row.style.display = '';
      return;
    }
    const text = (row.textContent || '').toLowerCase();
    const highCount = Number((row.children[3] || {}).textContent || '0');
    const findingsCount = Number((row.children[4] || {}).textContent || '0');
    const riskMatch = !riskFilter || !riskFilter.value ||
      (riskFilter.value === 'high' && highCount > 0) ||
      (riskFilter.value === 'findings' && findingsCount > 0);
    const match = (!query || text.indexOf(query) !== -1) && riskMatch;
    row.style.display = match ? '' : 'none';
    if (match) visible += 1;
  });

  const tbody = table.querySelector('tbody');
  if (!tbody) return;
  let emptyRow = document.getElementById('casesEmptySearch');
  if (!visible && rows.length) {
    if (!emptyRow) {
      emptyRow = document.createElement('tr');
      emptyRow.id = 'casesEmptySearch';
      emptyRow.innerHTML = '<td colspan="6" class="small">No cases match the current search.</td>';
      tbody.appendChild(emptyRow);
    }
  } else if (emptyRow) {
    emptyRow.remove();
  }
}

async function previewCase(caseId) {
  const inspector = document.getElementById('caseInspector');
  if (!inspector) return;
  currentCasePreviewId = caseId;
  document.querySelectorAll('.case-row').forEach((row) => {
    row.classList.toggle('selected', row.getAttribute('data-case-id') === caseId);
  });

  inspector.innerHTML = '<div class="small">Loading case...</div>';

  try {
    const r = await fetch('/cases/' + encodeURIComponent(caseId) + '/report');
    const data = await safeJson(r);
    if (!r.ok || !data.ok || !data.report) {
      throw new Error((data && data.message) || 'Failed to load case.');
    }

    const report = data.report;
    const caseInfo = report.case || {};
    const summary = ((report.triage || {}).summary) || {};
    inspector.innerHTML =
      '<div class="inspector-block">' +
      '<div class="section-label">Case</div>' +
      '<div class="inspector-title">' + escapeHtml(caseInfo.name || caseId) + '</div>' +
      '<div class="small">' + escapeHtml(caseId) + '</div>' +
      '</div>' +
      '<div class="inspector-stats">' +
      '<div><span>Examiner</span><b>' + escapeHtml(caseInfo.examiner || '-') + '</b></div>' +
      '<div><span>Findings</span><b>' + Number(summary.scored_findings || 0) + '</b></div>' +
      '<div><span>High risk</span><b>' + Number(summary.high_risk || 0) + '</b></div>' +
      '<div><span>Candidates</span><b>' + Number(summary.total_candidates || 0) + '</b></div>' +
      '</div>' +
      '<div class="action-row">' +
      '<button type="button" class="btn" onclick="openCaseFromWorkspace(\'' + escapeJs(caseId) + '\')">Open Report</button>' +
      '<button type="button" class="btn secondary" onclick="deleteCase(\'' + escapeJs(caseId) + '\')">Delete Case</button>' +
      '<a class="btn secondary" href="/cases/' + encodeURIComponent(caseId) + '/file/report.json">report.json</a>' +
      '</div>';
  } catch (err) {
    inspector.innerHTML = '<div class="small">' + escapeHtml(err instanceof Error ? err.message : 'Failed to load case.') + '</div>';
  }
}

function openCaseFromWorkspace(caseId) {
  try {
    sessionStorage.setItem('zmffOpenCase', caseId);
  } catch (_) {
    // Ignore storage issues and still navigate.
  }
  if (window.location.pathname !== '/reports') {
    window.location.href = '/reports';
    return;
  }
  openCaseReport(caseId);
}

async function openCaseReport(caseId) {
  const summary = document.getElementById('reportSummary');
  const details = document.getElementById('findingDetails');
  try {
    const r = await fetch('/cases/' + encodeURIComponent(caseId) + '/report');
    const data = await safeJson(r);
    if (!r.ok || !data.ok || !data.report) {
      throw new Error((data && data.message) || 'Failed to open case report.');
    }
    currentCaseReport = data.report;
    const triage = currentCaseReport.triage || {};
    const stats = triage.summary || {};
    const malwareTypes = stats.malware_types || {};
    const malwareSummary = Object.keys(malwareTypes).length
      ? ' Types ' + Object.entries(malwareTypes).map(([name, count]) => name + ': ' + Number(count || 0)).join(', ')
      : '';
    if (summary) {
      summary.textContent = 'Case ' + caseId + ': Findings ' + Number(stats.scored_findings || 0) +
        ', High ' + Number(stats.high_risk || 0) + ', Total candidates ' + Number(stats.total_candidates || 0) + '.';
      summary.textContent += malwareSummary;
    }
    if (details) {
      details.innerHTML = 'Select a finding row to inspect classification, evidence, and persistence context.';
    }
    const reportBtn = document.getElementById('exportReportJson');
    const hashesBtn = document.getElementById('exportHashesCsv');
    const persBtn = document.getElementById('exportPersistenceJson');
    const deleteBtn = document.getElementById('deleteCaseBtn');
    if (reportBtn) {
      reportBtn.style.display = 'inline-flex';
      reportBtn.href = '/cases/' + encodeURIComponent(caseId) + '/file/report.json';
    }
    if (hashesBtn) {
      hashesBtn.style.display = 'inline-flex';
      hashesBtn.href = '/cases/' + encodeURIComponent(caseId) + '/file/hashes.csv';
    }
    if (persBtn) {
      persBtn.style.display = 'inline-flex';
      persBtn.href = '/cases/' + encodeURIComponent(caseId) + '/file/persistence.json';
    }
    if (deleteBtn) {
      deleteBtn.style.display = 'inline-flex';
      deleteBtn.setAttribute('data-case-id', caseId);
    }
    renderCaseFindings();
  } catch (err) {
    if (summary) {
      summary.textContent = err instanceof Error ? err.message : 'Failed to load report.';
    }
    if (details) {
      details.innerHTML = 'No finding details available.';
    }
    const deleteBtn = document.getElementById('deleteCaseBtn');
    if (deleteBtn) {
      deleteBtn.style.display = 'none';
      deleteBtn.removeAttribute('data-case-id');
    }
  }
}

function renderCaseFindings() {
  const rowsEl = document.getElementById('reportRows');
  if (!rowsEl) return;
  const findings = (((currentCaseReport || {}).triage || {}).findings) || [];
  if (!findings.length) {
    rowsEl.innerHTML = '<tr><td colspan="6" class="small">No findings for current filters.</td></tr>';
    return;
  }

  const risk = (document.getElementById('filterRisk') || {}).value || '';
  const source = (document.getElementById('filterSource') || {}).value || '';
  const yara = (document.getElementById('filterYara') || {}).value || '';
  const query = (((document.getElementById('filterQuery') || {}).value) || '').toLowerCase();

  const filtered = findings.filter((f) => {
    const cand = f.candidate || {};
    const score = f.score || {};
    const analysis = f.analysis || {};
    const sources = cand.source || [];
    const label = score.label || '';
    const hasYara = (analysis.yara_matches || []).length > 0;
    const hay = ((cand.path || '') + ' ' + (cand.sha256 || '')).toLowerCase();

    if (risk && label !== risk) return false;
    if (source && sources.indexOf(source) === -1) return false;
    if (yara === 'yes' && !hasYara) return false;
    if (yara === 'no' && hasYara) return false;
    if (query && hay.indexOf(query) === -1) return false;
    return true;
  });

  if (!filtered.length) {
    rowsEl.innerHTML = '<tr><td colspan="6" class="small">No findings for current filters.</td></tr>';
    return;
  }

  rowsEl.innerHTML = filtered.map((f, idx) => {
    const cand = f.candidate || {};
    const score = f.score || {};
    const analysis = f.analysis || {};
    const classification = analysis.classification || {};
    return '<tr>' +
      '<td>' + escapeHtml(score.label || '') + '</td>' +
      '<td>' + escapeHtml(classification.malware_type || 'unknown') + '</td>' +
      '<td class="small">' + escapeHtml(classification.family_label || 'UNCLASSIFIED') + '</td>' +
      '<td>' + Number(score.score || 0) + '</td>' +
      '<td class="small">' + escapeHtml(cand.path || '') + '</td>' +
      '<td><button type="button" class="btn secondary" onclick="showFindingDetail(' + idx + ', this)">View</button></td>' +
      '</tr>';
  }).join('');

  window.__filteredFindings = filtered;
}

function showFindingDetail(index, button) {
  const details = document.getElementById('findingDetails');
  const findings = window.__filteredFindings || [];
  const f = findings[index];
  if (!f || !details) return;
  if (button) {
    document.querySelectorAll('#reportRows tr').forEach((row) => row.classList.remove('selected'));
    const row = button.closest('tr');
    if (row) row.classList.add('selected');
  }
  const cand = f.candidate || {};
  const analysis = f.analysis || {};
  const score = f.score || {};
  const classification = analysis.classification || {};
  const yaraList = (analysis.yara_matches || []).map((m) => m.rule).join(', ') || 'None';
  const reasons = (score.reasons || []).map((item) => escapeHtml(item)).join('<br/>') || 'No reasons available.';
  const pers = (analysis.persistence_links || []).map((x) => (x.source || '') + ':' + (x.name || '')).join(', ') || 'None';
  const iocSummary = (analysis.ioc_hits || []).map((hit) => {
    const match = hit.match || {};
    return match.indicator || match.path_contains || match.sha256 || match.content_contains || match.type || hit.type || '';
  }).filter((item) => item).join(', ') || 'None';
  const classificationReasons = (classification.rationale || []).map((item) => escapeHtml(item)).join('<br/>') || 'No classification rationale available.';
  details.innerHTML =
    '<b>Score:</b> ' + Number(score.score || 0) + ' (' + escapeHtml(score.label || '') + ')<br/>' +
    '<b>Malware type:</b> ' + escapeHtml(classification.malware_type || 'unknown') + '<br/>' +
    '<b>Family label:</b> ' + escapeHtml(classification.family_label || 'UNCLASSIFIED') + '<br/>' +
    '<b>Profile:</b> ' + escapeHtml(classification.profile_name || 'None') + '<br/>' +
    '<b>Confidence:</b> ' + escapeHtml(classification.confidence || 'unknown') + '<br/>' +
    '<b>Confidence score:</b> ' + Number(classification.confidence_score || 0) + '/100<br/>' +
    '<b>Classification rationale:</b><br/>' + classificationReasons + '<br/><br/>' +
    '<b>Reasons:</b><br/>' + reasons + '<br/><br/>' +
    '<b>Path:</b> ' + escapeHtml(cand.path || '') + '<br/>' +
    '<b>SHA256:</b> ' + escapeHtml(cand.sha256 || '') + '<br/>' +
    '<b>Sources:</b> ' + escapeHtml((cand.source || []).join(', ')) + '<br/>' +
    '<b>YARA:</b> ' + escapeHtml(yaraList) + '<br/>' +
    '<b>IOCs:</b> ' + escapeHtml(iocSummary) + '<br/>' +
    '<b>PE Entropy:</b> ' + (analysis.entropy == null ? 'N/A' : Number(analysis.entropy).toFixed(2)) + '<br/>' +
    '<b>Suspicious indicators:</b> ' + escapeHtml((analysis.suspicious_indicators || []).join(', ') || 'None') + '<br/>' +
    '<b>Persistence links:</b> ' + escapeHtml(pers);
}

function filterRuleList() {
  const list = document.getElementById('ruleList');
  const search = document.getElementById('ruleSearch');
  const severity = document.getElementById('ruleSeverityFilter');
  if (!list || !search || !severity) return;

  const query = String(search.value || '').trim().toLowerCase();
  let visible = 0;
  list.querySelectorAll('.rule-item').forEach((item) => {
    const text = (item.textContent || '').toLowerCase();
    const itemSeverity = String(item.getAttribute('data-severity') || '').toLowerCase();
    const match = (!query || text.indexOf(query) !== -1) && (!severity.value || itemSeverity === severity.value);
    item.style.display = match ? '' : 'none';
    if (match) visible += 1;
  });

  let empty = document.getElementById('ruleListEmpty');
  if (!visible) {
    if (!empty) {
      empty = document.createElement('div');
      empty.id = 'ruleListEmpty';
      empty.className = 'empty-state small';
      empty.textContent = 'No rules match';
      list.appendChild(empty);
    }
  } else if (empty) {
    empty.remove();
  }
}

function selectRule(button) {
  const inspector = document.getElementById('ruleInspector');
  if (!button || !inspector) return;
  const manageActions = button.getAttribute('data-can-manage') === 'true'
    ? '<div class="action-row" style="margin-top:12px;">' +
      '<button type="button" class="btn secondary" onclick="deleteRule(\'' + escapeJs(button.getAttribute('data-rule-id') || '') + '\')">Delete Rule</button>' +
      '</div>'
    : '';
  document.querySelectorAll('.rule-item').forEach((item) => item.classList.remove('active'));
  button.classList.add('active');
  inspector.innerHTML =
    '<div class="inspector-block">' +
    '<div class="section-label">Rule</div>' +
    '<div class="inspector-title">' + escapeHtml(button.getAttribute('data-name') || '') + '</div>' +
    '<div class="small">' + escapeHtml(button.getAttribute('data-rule-id') || '') + '</div>' +
    '</div>' +
    '<div class="inspector-stats">' +
    '<div><span>Family</span><b>' + escapeHtml(button.getAttribute('data-sample') || '-') + '</b></div>' +
    '<div><span>Severity</span><b>' + escapeHtml(button.getAttribute('data-severity') || '-') + '</b></div>' +
    '<div><span>Strict</span><b>' + escapeHtml(button.getAttribute('data-strict') || '-') + '</b></div>' +
    '</div>' +
    '<div class="small" style="margin-top:12px;"><b>Reference:</b> ' + escapeHtml(button.getAttribute('data-reference') || 'Not provided') + '</div>' +
    manageActions +
    '<pre style="white-space:pre-wrap; margin-top:16px;">' + escapeHtml(button.getAttribute('data-source') || '') + '</pre>';
}

function toggleRuleForm() {
  const form = document.getElementById('ruleAddForm');
  if (!form) return;
  form.style.display = form.style.display === 'none' ? 'grid' : 'none';
}

async function addRule(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const msg = document.getElementById('ruleFormMessage');
  try {
    const r = await csrfFetch('/rules/add', { method: 'POST', body: new FormData(form) });
    const data = await safeJson(r);
    if (!r.ok || !data.ok) {
      throw new Error((data && data.message) || 'Rule save failed.');
    }
    location.reload();
  } catch (err) {
    if (msg) msg.textContent = err instanceof Error ? err.message : 'Rule save failed.';
  }
}

async function deleteRule(ruleId) {
  if (!ruleId || !confirm('Delete rule ' + ruleId + '?')) return;
  try {
    const r = await csrfFetch('/rules/delete/' + encodeURIComponent(ruleId), { method: 'POST' });
    const data = await safeJson(r);
    if (!r.ok || !data.ok) {
      throw new Error((data && data.message) || 'Rule delete failed.');
    }
    location.reload();
  } catch (err) {
    const inspector = document.getElementById('ruleInspector');
    if (inspector) {
      inspector.innerHTML = '<div class="small">' + escapeHtml(err instanceof Error ? err.message : 'Rule delete failed.') + '</div>';
    }
  }
}

function initializeWorkspace() {
  const firstTab = document.querySelector('[data-scan-tab].active');
  if (firstTab) {
    setScanTab(firstTab.getAttribute('data-scan-tab') || 'quick');
  }

  filterCasesTable();
  filterRuleList();
  filterIocList();

  try {
    const pendingCase = sessionStorage.getItem('zmffOpenCase');
    if (pendingCase && window.location.pathname === '/reports') {
      sessionStorage.removeItem('zmffOpenCase');
      openCaseReport(pendingCase);
    }
  } catch (_) {
    // Ignore storage issues.
  }

  const firstRule = document.querySelector('.rule-item');
  if (firstRule) {
    if (firstRule.classList.contains('ioc-item')) {
      selectIoc(firstRule);
    } else {
      selectRule(firstRule);
    }
  }

  const firstCase = document.querySelector('.case-row');
  if (firstCase && window.location.pathname === '/cases-ui') {
    previewCase(firstCase.getAttribute('data-case-id') || '');
  }
}

async function browseFolder() {
  const box = document.getElementById('resultBox');
  try {
    const r = await csrfFetch('/browse/folder', { method: 'POST' });
    const data = await safeJson(r);
    if (!r.ok || !data.ok || !data.path) {
      throw new Error((data && data.message) || 'Browse failed.');
    }
    const input = document.getElementById('target');
    if (input) input.value = data.path;
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Browse failed.';
    if (box) {
      box.innerHTML = '<div class="flash"><b>Browse error:</b> ' + msg + '</div>';
    }
  }
}

async function browseFile() {
  const box = document.getElementById('resultBox');
  try {
    const r = await csrfFetch('/browse/file', { method: 'POST' });
    const data = await safeJson(r);
    if (!r.ok || !data.ok || !data.path) {
      throw new Error((data && data.message) || 'Browse failed.');
    }
    const input = document.getElementById('target');
    if (input) input.value = data.path;
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Browse failed.';
    if (box) {
      box.innerHTML = '<div class="flash"><b>Browse error:</b> ' + msg + '</div>';
    }
  }
}

async function deleteScan(scanId) {
  const box = document.getElementById('resultBox');
  if (!confirm('Delete scan ' + scanId + ' and its reports?')) {
    return;
  }

  try {
    const r = await csrfFetch('/scans/delete/' + encodeURIComponent(scanId), { method: 'POST' });
    const data = await safeJson(r);
    if (!r.ok || !data.ok) {
      throw new Error((data && data.message) || 'Delete failed.');
    }
    location.reload();
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Delete failed.';
    if (box) {
      box.innerHTML = '<div class="flash"><b>Delete error:</b> ' + msg + '</div>';
    }
  }
}

async function deleteReport(scanId) {
  const box = document.getElementById('resultBox');
  if (!confirm('Delete report files for ' + scanId + '?')) {
    return;
  }

  try {
    const r = await csrfFetch('/reports/delete/' + encodeURIComponent(scanId), { method: 'POST' });
    const data = await safeJson(r);
    if (!r.ok || !data.ok) {
      throw new Error((data && data.message) || 'Delete report failed.');
    }
    if (box) {
      box.innerHTML = '<div class="flash"><b>Report deleted:</b> ' + escapeHtml(scanId) + '</div>';
      return;
    }
    location.reload();
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Delete report failed.';
    if (box) {
      box.innerHTML = '<div class="flash"><b>Delete report error:</b> ' + msg + '</div>';
    }
  }
}

async function deleteCase(caseId) {
  const summary = document.getElementById('reportSummary');
  const inspector = document.getElementById('caseInspector');
  if (!confirm('Delete case ' + caseId + ' from ZMFF? Case files will be removed when the OS permits it.')) {
    return;
  }

  try {
    const r = await csrfFetch('/cases/delete/' + encodeURIComponent(caseId), { method: 'POST' });
    const data = await safeJson(r);
    if (!r.ok || !data.ok) {
      throw new Error((data && data.message) || 'Delete case failed.');
    }

    if (currentCaseId() === caseId) {
      currentCaseReport = null;
      const rowsEl = document.getElementById('reportRows');
      const details = document.getElementById('findingDetails');
      const deleteBtn = document.getElementById('deleteCaseBtn');
      if (summary) summary.textContent = 'Case deleted.';
      if (rowsEl) rowsEl.innerHTML = '<tr><td colspan="6" class="small">No report loaded.</td></tr>';
      if (details) details.innerHTML = 'Select a finding';
      if (deleteBtn) {
        deleteBtn.style.display = 'none';
        deleteBtn.removeAttribute('data-case-id');
      }
    }

    if (inspector && currentCasePreviewId === caseId) {
      inspector.innerHTML = '<div class="small">Case deleted.</div>';
      currentCasePreviewId = null;
    }

    await refreshCases();
    document.querySelectorAll('.case-chip-row .tag-button').forEach((button) => {
      if ((button.getAttribute('data-case-id') || '').trim() === (caseId || '').trim()) {
        button.remove();
      }
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Delete case failed.';
    if (summary) {
      summary.textContent = msg;
    } else if (inspector) {
      inspector.innerHTML = '<div class="small">' + escapeHtml(msg) + '</div>';
    }
  }
}

function deleteCurrentCase() {
  const deleteBtn = document.getElementById('deleteCaseBtn');
  const caseId = deleteBtn ? deleteBtn.getAttribute('data-case-id') || currentCaseId() : currentCaseId();
  if (!caseId) {
    const summary = document.getElementById('reportSummary');
    if (summary) summary.textContent = 'No case selected.';
    return;
  }
  deleteCase(caseId);
}

async function clearScans() {
  const box = document.getElementById('resultBox');
  if (!confirm('Clear all scan history and related reports?')) {
    return;
  }

  try {
    const r = await csrfFetch('/scans/clear', { method: 'POST' });
    const data = await safeJson(r);
    if (!r.ok || !data.ok) {
      throw new Error((data && data.message) || 'Clear failed.');
    }
    location.reload();
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Clear failed.';
    if (box) {
      box.innerHTML = '<div class="flash"><b>Clear error:</b> ' + msg + '</div>';
    }
  }
}

async function safeJson(response) {
  try {
    return await response.json();
  } catch (_) {
    return {};
  }
}

function escapeHtml(input) {
  return String(input)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function escapeJs(input) {
  return String(input).replaceAll('\\', '\\\\').replaceAll("'", "\\'");
}

function goBackView() {
  window.history.back();
}

function goForwardView() {
  window.history.forward();
}

function filterIocList() {
  const list = document.getElementById('iocList');
  const search = document.getElementById('iocSearch');
  if (!list || !search) return;
  const query = String(search.value || '').trim().toLowerCase();
  let visible = 0;

  list.querySelectorAll('.ioc-item').forEach((item) => {
    const hay = ((item.getAttribute('data-ioc-search') || '') + ' ' + (item.textContent || '')).toLowerCase();
    const match = !query || hay.indexOf(query) !== -1;
    item.style.display = match ? '' : 'none';
    if (match) visible += 1;
  });

  let empty = document.getElementById('iocListEmpty');
  if (!visible) {
    if (!empty) {
      empty = document.createElement('div');
      empty.id = 'iocListEmpty';
      empty.className = 'empty-state small';
      empty.textContent = 'No indicators match';
      list.appendChild(empty);
    }
  } else if (empty) {
    empty.remove();
  }
}

function selectIoc(button) {
  const inspector = document.getElementById('iocInspector');
  if (!button || !inspector) return;
  document.querySelectorAll('.ioc-item').forEach((item) => item.classList.remove('active'));
  button.classList.add('active');
  const title = button.getAttribute('data-ioc-title') || 'Indicator';
  const section = button.getAttribute('data-ioc-section') || '';
  const family = button.getAttribute('data-ioc-family') || 'Not provided';
  const type = button.getAttribute('data-ioc-type') || 'Not provided';
  const value = button.getAttribute('data-ioc-value') || 'Not provided';
  const reference = button.getAttribute('data-ioc-reference') || 'Not provided';
  const sectionKey = button.getAttribute('data-ioc-section-key') || '';
  const index = button.getAttribute('data-ioc-index') || '';
  const manageActions = button.getAttribute('data-can-manage') === 'true'
    ? '<div class="action-row" style="margin-top:12px;">' +
      '<button type="button" class="btn secondary" onclick="deleteIoc(\'' + escapeJs(sectionKey) + '\', ' + Number(index || 0) + ')">Delete IOC</button>' +
      '</div>'
    : '';
  inspector.innerHTML =
    '<div class="inspector-block">' +
    '<div class="section-label">Indicator</div>' +
    '<div class="inspector-title">' + escapeHtml(title) + '</div>' +
    '<div class="small">' + escapeHtml(section) + '</div>' +
    '</div>' +
    '<div class="inspector-stats">' +
    '<div><span>Family</span><b>' + escapeHtml(family) + '</b></div>' +
    '<div><span>Type</span><b>' + escapeHtml(type) + '</b></div>' +
    '</div>' +
    '<div class="small" style="margin-top:12px;"><b>Value:</b> ' + escapeHtml(value) + '</div>' +
    '<div class="small" style="margin-top:12px;"><b>Reference:</b> ' + escapeHtml(reference) + '</div>' +
    manageActions;
}

function toggleIocForm() {
  const form = document.getElementById('iocAddForm');
  if (!form) return;
  form.style.display = form.style.display === 'none' ? 'grid' : 'none';
}

async function addIoc(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const msg = document.getElementById('iocFormMessage');
  try {
    const r = await csrfFetch('/iocs/add', { method: 'POST', body: new FormData(form) });
    const data = await safeJson(r);
    if (!r.ok || !data.ok) {
      throw new Error((data && data.message) || 'IOC save failed.');
    }
    location.reload();
  } catch (err) {
    if (msg) msg.textContent = err instanceof Error ? err.message : 'IOC save failed.';
  }
}

async function deleteIoc(section, index) {
  if (!section || !confirm('Delete this IOC?')) return;
  const body = new FormData();
  body.append('section', section);
  body.append('index', String(index));
  try {
    const r = await csrfFetch('/iocs/delete', { method: 'POST', body });
    const data = await safeJson(r);
    if (!r.ok || !data.ok) {
      throw new Error((data && data.message) || 'IOC delete failed.');
    }
    location.reload();
  } catch (err) {
    const inspector = document.getElementById('iocInspector');
    if (inspector) {
      inspector.innerHTML = '<div class="small">' + escapeHtml(err instanceof Error ? err.message : 'IOC delete failed.') + '</div>';
    }
  }
}

async function setTemporaryPassword(event) {
  event.preventDefault();
  const form = event.currentTarget;
  const msg = document.getElementById('temporaryPasswordMessage');
  try {
    const r = await csrfFetch('/users/temporary-password', { method: 'POST', body: new FormData(form) });
    const data = await safeJson(r);
    if (!r.ok || !data.ok) {
      throw new Error((data && data.message) || 'Password update failed.');
    }
    form.reset();
    if (msg) msg.textContent = 'Temporary password set. The user must change it on next login.';
  } catch (err) {
    if (msg) msg.textContent = err instanceof Error ? err.message : 'Password update failed.';
  }
}

document.addEventListener('DOMContentLoaded', initializeWorkspace);
