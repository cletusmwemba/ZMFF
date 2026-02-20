async function runScan() {
  const btn = document.getElementById('scanBtn');
  const box = document.getElementById('resultBox');
  const target = document.getElementById('target').value;
  const mode = document.getElementById('mode').value;
  const body = new FormData();
  body.append('target', target);
  body.append('mode', mode);

  showProgressPanel();
  updateProgressUI(0, 'Starting scan...', '');
  box.innerHTML = '';
  btn.disabled = true;
  btn.textContent = 'Scanning...';

  try {
    const r = await fetch('/scan/start', { method: 'POST', body });
    const start = await safeJson(r);
    if (!r.ok || !start.ok || !start.scan_id) {
      throw new Error((start && start.message) || 'Could not start scan.');
    }

    const finalState = await pollProgress(start.scan_id);
    const findings = Number(finalState.findings_count || 0);
    box.innerHTML = '<div class="flash"><b>Scan complete:</b> ' + start.scan_id +
      '<br><span class="small">Findings: ' + findings + '</span></div>';
    if (finalState.report_html) {
      box.innerHTML += '<div class="flash"><a class="btn" href="' + finalState.report_html + '">Open HTML report</a> ' +
        '<a class="btn secondary" href="' + finalState.report_xlsx + '">Download Excel</a></div>';
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : 'Scan failed.';
    updateProgressUI(1, 'Scan failed.', msg);
    box.innerHTML = '<div class="flash"><b>Scan error:</b> ' + msg + '</div>';
  } finally {
    btn.disabled = false;
    btn.textContent = 'Run Scan';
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

async function browseFolder() {
  const box = document.getElementById('resultBox');
  try {
    const r = await fetch('/browse', { method: 'POST' });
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
    const r = await fetch('/scans/delete/' + encodeURIComponent(scanId), { method: 'POST' });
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

async function clearScans() {
  const box = document.getElementById('resultBox');
  if (!confirm('Clear all scan history and related reports?')) {
    return;
  }

  try {
    const r = await fetch('/scans/clear', { method: 'POST' });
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
