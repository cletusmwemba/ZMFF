async function runScan() {
  const target = document.getElementById('target').value;
  const mode = document.getElementById('mode').value;
  const body = new FormData();
  body.append('target', target);
  body.append('mode', mode);

  const btn = document.getElementById('scanBtn');
  btn.disabled = true;
  btn.textContent = 'Scanning...';

  const r = await fetch('/scan', { method: 'POST', body });
  const data = await r.json();

  btn.disabled = false;
  btn.textContent = 'Run Scan';

  const box = document.getElementById('resultBox');
  box.innerHTML = '<div class="flash"><b>Scan complete:</b> ' + data.scan_id +
    '<br><span class="small">Findings: ' + data.findings_count + '</span></div>';
  if (data.report_html) {
    box.innerHTML += '<div class="flash"><a class="btn" href="' + data.report_html + '">Open HTML report</a> ' +
                     '<a class="btn secondary" href="' + data.report_xlsx + '">Download Excel</a></div>';
  }
  location.reload();
}
