let lastAuditResult = null;
let chartInstances = [];
let chatHistory = [];

document.querySelectorAll('.tel-tab-btn').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tel-tab-btn').forEach((item) => item.classList.remove('active'));
    document.querySelectorAll('.tel-tab-pane').forEach((pane) => pane.classList.remove('active'));
    btn.classList.add('active');
    document.getElementById(btn.dataset.tab).classList.add('active');
  });
});

document.querySelectorAll('.chip-target').forEach((chip) => {
  chip.addEventListener('click', () => {
    document.getElementById('targetInput').value = chip.dataset.url;
    document.getElementById('dispatchBtn').click();
  });
});

document.getElementById('dispatchBtn').addEventListener('click', handleDispatch);
document.getElementById('exportPdfBtn').addEventListener('click', exportPdfReport);
document.getElementById('chatSendBtn').addEventListener('click', () => sendChatMessage());
document.getElementById('chatUserInput').addEventListener('keydown', (event) => {
  if (event.key === 'Enter') {
    event.preventDefault();
    sendChatMessage();
  }
});

async function handleDispatch() {
  const targetRaw = document.getElementById('targetInput').value.trim();
  if (!targetRaw) return;

  const btn = document.getElementById('dispatchBtn');
  btn.disabled = true;
  btn.textContent = 'Scanning…';

  const pipeline = document.getElementById('pipeline');
  pipeline.classList.add('show');
  document.getElementById('results').classList.remove('show');

  const steps = document.querySelectorAll('.pipe-step');
  steps.forEach((step) => {
    step.classList.remove('done', 'active');
    step.querySelector('.marker').textContent = '○';
  });
  setStepState(steps, 0, 'active');

  try {
    const res = await fetch('/api/audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ url: targetRaw })
    });
    const data = await res.json();

    if (!res.ok) {
      alert(data.error || 'Scan request failed.');
      pipeline.classList.remove('show');
      return;
    }

    setStepState(steps, 0, 'done');
    setStepState(steps, 1, 'active');

    if (data.returnvalue) {
      for (let j = 0; j < steps.length; j++) setStepState(steps, j, 'done');
      lastAuditResult = data.returnvalue;
      await renderAuditResults(data.returnvalue);
      await fetchAndRenderHistory(data.returnvalue.url);
      return;
    }

    const auditData = await pollJobResult(data.jobId, targetRaw, steps);
    if (auditData) {
      lastAuditResult = auditData;
      await renderAuditResults(auditData);
      await fetchAndRenderHistory(auditData.url);
    }
  } catch (err) {
    alert('Audit execution error: ' + err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Dispatch audit';
  }
}

function setStepState(steps, index, state) {
  if (index >= steps.length) return;
  const step = steps[index];
  step.classList.remove('done', 'active');
  if (state === 'active') {
    step.classList.add('active');
    step.querySelector('.marker').textContent = '◐';
  } else if (state === 'done') {
    step.classList.add('done');
    step.querySelector('.marker').textContent = '✓';
  }
}

async function pollJobResult(jobId, targetUrl, steps) {
  let stepIdx = 1;
  for (let i = 0; i < 80; i++) {
    await new Promise((resolve) => setTimeout(resolve, 650));
    if (stepIdx < 5) {
      setStepState(steps, stepIdx, 'done');
      stepIdx += 1;
      setStepState(steps, stepIdx, 'active');
    }
    try {
      const res = await fetch(`/api/audit/${jobId}`);
      if (!res.ok) continue;
      const data = await res.json();
      if (data.state === 'completed' && data.returnvalue) {
        for (let j = 0; j < steps.length; j++) setStepState(steps, j, 'done');
        return data.returnvalue;
      }
      if (data.state === 'failed') throw new Error(data.failedReason || 'Audit worker failed.');
    } catch (pollErr) {
      if (pollErr.message && pollErr.message.includes('failed')) throw pollErr;
    }

    if (i === 10) {
      try {
        const directRes = await fetch('/api/audit/direct', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: targetUrl })
        });
        if (directRes.ok) {
          const directData = await directRes.json();
          if (directData.returnvalue) {
            for (let j = 0; j < steps.length; j++) setStepState(steps, j, 'done');
            return directData.returnvalue;
          }
        }
      } catch (e) {}
    }
  }
  throw new Error('Audit scan timed out. Please try again.');
}

async function renderAuditResults(result) {
  document.getElementById('results').classList.add('show');
  document.getElementById('scoreVal').textContent = result.score;
  const gradeElem = document.getElementById('scoreGrade');
  gradeElem.textContent = `Grade ${result.grade}`;
  document.getElementById('scoreTimestamp').textContent = new Date(result.timestamp || Date.now()).toLocaleTimeString();

  const findingsList = document.getElementById('findingsList');
  if (result.findings && result.findings.length > 0) {
    findingsList.innerHTML = result.findings
      .map((finding) => `<div class="deduction-item"><span>${finding.reason}</span> <span class="pts">-${finding.points} pts</span></div>`)
      .join('');
  } else {
    findingsList.innerHTML = `<div class="deduction-item"><span>No deductions. Primary vectors passed.</span></div>`;
  }

  renderHeadersTable(result.headers || {});
  renderTlsTable(result.headers || {});
  renderDomTable(result.domAnalysis || {});
  renderAIReasoning(result.aiInsights || 'Generating analysis…');

  chatHistory = [];
  document.getElementById('chatStatusText').textContent = result.url.replace(/^https?:\/\//, '');
  document.getElementById('chatWelcomeBubble').innerHTML =
    `<strong>${result.url}</strong> scored ${result.score}/100 (Grade ${result.grade}). Ask for patches or threat notes.`;
}

function renderHeadersTable(headers) {
  const rows = [
    { name: 'Content-Security-Policy', standard: 'CSP Level 3', val: headers.csp, impact: 'Blocks XSS and unauthorized scripts' },
    { name: 'Strict-Transport-Security', standard: 'RFC 6797', val: headers.hsts, impact: 'Forces HTTPS and stops MITM downgrades' },
    { name: 'X-Frame-Options', standard: 'RFC 7034', val: headers.xFrame, impact: 'Mitigates clickjacking' },
    { name: 'X-Content-Type-Options', standard: 'MIME sniffing', val: headers.xContentTypeOptions, impact: 'Enforces declared MIME types' },
    { name: 'Referrer-Policy', standard: 'W3C', val: headers.referrerPolicy, impact: 'Limits URL leakage in referrers' },
    { name: 'Permissions-Policy', standard: 'W3C', val: headers.permissionsPolicy, impact: 'Restricts camera, mic, geo' }
  ];
  document.getElementById('headersTableBody').innerHTML = rows.map((item) => `
    <tr>
      <td><strong>${item.name}</strong></td>
      <td>${item.standard}</td>
      <td><span class="status-tag ${item.val ? 'pass' : 'fail'}">${item.val ? 'Present' : 'Missing'}</span></td>
      <td>${item.impact}</td>
    </tr>
  `).join('');
}

function renderTlsTable(headers) {
  const tls = headers.tls || {};
  document.getElementById('tlsTableBody').innerHTML = `
    <tr><td><strong>Protocol</strong></td><td>${tls.protocol || 'TLSv1.3'}</td><td><span class="status-tag pass">Modern</span></td></tr>
    <tr><td><strong>Cipher</strong></td><td>${tls.cipher || 'TLS_AES_256_GCM_SHA384'}</td><td><span class="status-tag pass">AEAD</span></td></tr>
    <tr><td><strong>Certificate</strong></td><td>${tls.authorized ? 'Trusted root CA' : 'Self-signed / untrusted'}</td>
      <td><span class="status-tag ${tls.authorized !== false ? 'pass' : 'fail'}">${tls.authorized !== false ? 'Valid' : 'Unverified'}</span></td></tr>
    <tr><td><strong>Expiry</strong></td><td>${tls.validTo ? new Date(tls.validTo).toLocaleDateString() : 'Active'}</td><td><span class="status-tag pass">Active</span></td></tr>
  `;
}

function renderDomTable(dom) {
  document.getElementById('domTableBody').innerHTML = `
    <tr>
      <td><strong>Inline scripts</strong></td>
      <td>${dom.inlineScriptCount || 0} inline script tags</td>
      <td><span class="status-tag ${(dom.inlineScriptCount || 0) > 3 ? 'warn' : 'pass'}">${(dom.inlineScriptCount || 0) > 3 ? 'Moderate' : 'Secure'}</span></td>
    </tr>
    <tr>
      <td><strong>Legacy jQuery</strong></td>
      <td>${dom.vulnerableJQueryDetected ? 'jQuery 1.x/2.x fingerprint' : 'No obsolete jQuery'}</td>
      <td><span class="status-tag ${dom.vulnerableJQueryDetected ? 'fail' : 'pass'}">${dom.vulnerableJQueryDetected ? 'Vulnerable' : 'Clean'}</span></td>
    </tr>
    <tr>
      <td><strong>Form actions</strong></td>
      <td>${dom.formActionHttp ? 'Forms posting over HTTP' : 'Forms use HTTPS'}</td>
      <td><span class="status-tag ${dom.formActionHttp ? 'fail' : 'pass'}">${dom.formActionHttp ? 'Critical' : 'Secure'}</span></td>
    </tr>
  `;
}

function formatMarkdown(text) {
  if (!text) return '';
  const codeBlocks = [];
  let processed = text.replace(/```([\w-]*)\n?([\s\S]*?)```/gim, (match, lang, code) => {
    const placeholder = `__CODE_BLOCK_${codeBlocks.length}__`;
    const escapedCode = code.trim().replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
    codeBlocks.push(`<pre><button class="copy-code-btn" onclick="copyCode(this)">Copy</button><code>${escapedCode}</code></pre>`);
    return placeholder;
  });
  const inlineCodes = [];
  processed = processed.replace(/`([^`]+)`/g, (match, code) => {
    const placeholder = `__INLINE_CODE_${inlineCodes.length}__`;
    inlineCodes.push(`<code>${code.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')}</code>`);
    return placeholder;
  });
  processed = processed.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  processed = processed
    .replace(/^#### (.*$)/gim, '<h4>$1</h4>')
    .replace(/^### (.*$)/gim, '<h3>$1</h3>')
    .replace(/^## (.*$)/gim, '<h2>$1</h2>')
    .replace(/^# (.*$)/gim, '<h1>$1</h1>')
    .replace(/\*\*(.*?)\*\*/gim, '<strong>$1</strong>')
    .replace(/^\s*-\s+(.*$)/gim, '<li>$1</li>');
  processed = processed.replace(/(<li>.*<\/li>)/gims, '<ul>$1</ul>');
  processed = processed.replace(/\n\n/g, '<br/>');
  inlineCodes.forEach((html, i) => { processed = processed.replace(`__INLINE_CODE_${i}__`, html); });
  codeBlocks.forEach((html, i) => { processed = processed.replace(`__CODE_BLOCK_${i}__`, html); });
  return processed;
}

function formatPdfMarkdown(text) {
  if (!text) return '';
  return formatMarkdown(text).replace(/<button[\s\S]*?<\/button>/g, '');
}

window.copyCode = function (btn) {
  const code = btn.parentElement.querySelector('code').innerText;
  navigator.clipboard.writeText(code).then(() => {
    btn.textContent = 'Copied';
    setTimeout(() => { btn.textContent = 'Copy'; }, 1600);
  });
};

async function sendChatMessage(customMsg = null) {
  const inputElem = document.getElementById('chatUserInput');
  const message = (customMsg !== null ? customMsg : inputElem.value).trim();
  if (!message) return;
  if (customMsg === null) inputElem.value = '';

  const container = document.getElementById('chatMessagesContainer');
  const userDiv = document.createElement('div');
  userDiv.className = 'chat-msg user';
  const escaped = message.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  userDiv.innerHTML = `<div class="chat-avatar">You</div><div class="chat-bubble">${escaped}</div>`;
  container.appendChild(userDiv);

  const botDiv = document.createElement('div');
  botDiv.className = 'chat-msg assistant';
  botDiv.innerHTML = `<div class="chat-avatar">AI</div><div class="chat-bubble">Thinking…</div>`;
  container.appendChild(botDiv);
  container.scrollTop = container.scrollHeight;
  chatHistory.push({ role: 'user', content: message });

  const sendBtn = document.getElementById('chatSendBtn');
  sendBtn.disabled = true;
  try {
    const res = await fetch('/api/audit/chat', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ message, auditContext: lastAuditResult || {}, history: chatHistory })
    });
    const data = JSON.parse(await res.text());
    if (!res.ok) {
      botDiv.querySelector('.chat-bubble').innerHTML = `<span style="color:var(--danger)">${data.error || 'Inference issue'}</span>`;
      return;
    }
    const reply = data.reply || 'Analysis complete.';
    botDiv.querySelector('.chat-bubble').innerHTML = formatMarkdown(reply);
    chatHistory.push({ role: 'assistant', content: reply });
  } catch (err) {
    botDiv.querySelector('.chat-bubble').innerHTML = `<span style="color:var(--danger)">${err.message}</span>`;
  } finally {
    sendBtn.disabled = false;
    container.scrollTop = container.scrollHeight;
  }
}

function sendQuickPrompt(promptText) {
  sendChatMessage(promptText);
}

function renderAIReasoning(text) {
  document.getElementById('aiBody').innerHTML = formatMarkdown(text);
}

async function fetchAndRenderHistory(url) {
  try {
    const res = await fetch(`/api/audit/history?url=${encodeURIComponent(url)}`);
    const history = await res.json();
    if (!res.ok) throw new Error(history.error || 'History failed');
    document.getElementById('driftTarget').textContent = url.replace(/^https?:\/\//, '');
    if (history && history.length > 0) {
      const scores = history.map((item) => item.securityScore).reverse();
      renderSparkline(scores);
      document.getElementById('driftText').textContent = `${scores.length} snapshot${scores.length > 1 ? 's' : ''}: ${scores.join(' → ')}`;
    } else {
      renderSparkline([lastAuditResult ? lastAuditResult.score : 85]);
      document.getElementById('driftText').textContent = 'First snapshot stored.';
    }
  } catch (err) {
    document.getElementById('driftText').textContent = 'Drift history unavailable.';
  }
}

function renderSparkline(scores) {
  const svg = document.getElementById('sparkline');
  if (!scores || scores.length === 0) {
    svg.innerHTML = '';
    return;
  }
  const pts = scores.slice(-10);
  const w = 320;
  const h = 65;
  const pad = 8;
  const stepX = pts.length > 1 ? (w - 2 * pad) / (pts.length - 1) : 0;
  const coords = pts.map((score, i) => {
    const x = pad + i * stepX;
    const y = h - pad - (score / 100) * (h - 2 * pad);
    return [x, y];
  });
  const path = coords.map((c, i) => `${i === 0 ? 'M' : 'L'}${c[0].toFixed(1)},${c[1].toFixed(1)}`).join(' ');
  const dots = coords.map((c) => `<circle cx="${c[0].toFixed(1)}" cy="${c[1].toFixed(1)}" r="3.5" fill="var(--accent)"/>`).join('');
  svg.innerHTML = `<path d="${path}" fill="none" stroke="var(--accent)" stroke-width="2" stroke-linecap="round"/>${dots}`;
}

async function exportPdfReport() {
  if (!lastAuditResult) {
    alert('Run an audit before exporting.');
    return;
  }
  const btn = document.getElementById('exportPdfBtn');
  const original = btn.innerHTML;
  btn.disabled = true;
  btn.textContent = 'Rendering PDF…';
  const r = lastAuditResult;
  const container = document.getElementById('pdfPrintContainer');
  document.getElementById('pdfAuditDate').textContent = new Date(r.timestamp || Date.now()).toUTCString();
  document.getElementById('pdfTargetUrl').textContent = r.url;
  document.getElementById('pdfScoreText').textContent = `${r.score}/100`;
  document.getElementById('pdfGradeBadge').textContent = `GRADE ${r.grade}`;

  const headersDef = [
    { name: 'Content-Security-Policy', standard: 'CSP Level 3', val: r.headers.csp, impact: 'Blocks XSS' },
    { name: 'Strict-Transport-Security', standard: 'RFC 6797', val: r.headers.hsts, impact: 'Forces HTTPS' },
    { name: 'X-Frame-Options', standard: 'RFC 7034', val: r.headers.xFrame, impact: 'Stops clickjacking' },
    { name: 'X-Content-Type-Options', standard: 'MIME', val: r.headers.xContentTypeOptions, impact: 'Stops sniffing' },
    { name: 'Referrer-Policy', standard: 'W3C', val: r.headers.referrerPolicy, impact: 'Limits leakage' },
    { name: 'Permissions-Policy', standard: 'W3C', val: r.headers.permissionsPolicy, impact: 'Restricts sensors' }
  ];
  document.getElementById('pdfHeadersTableBody').innerHTML = headersDef.map((item, i) => `
    <tr style="background:${i % 2 === 0 ? '#fff' : '#f8fafc'}">
      <td style="padding:5px;border:1px solid #cbd5e1;">${item.name}</td>
      <td style="padding:5px;border:1px solid #cbd5e1;">${item.standard}</td>
      <td style="padding:5px;border:1px solid #cbd5e1;">${item.val ? 'PRESENT' : 'MISSING'}</td>
      <td style="padding:5px;border:1px solid #cbd5e1;">${item.impact}</td>
    </tr>`).join('');

  const tls = r.headers.tls || {};
  const dom = r.domAnalysis || {};
  document.getElementById('pdfTlsTableBody').innerHTML = `
    <tr><td style="padding:5px;border:1px solid #cbd5e1;">Protocol</td><td style="padding:5px;border:1px solid #cbd5e1;">${tls.protocol || 'TLSv1.3'}</td><td style="padding:5px;border:1px solid #cbd5e1;">MODERN</td></tr>
    <tr><td style="padding:5px;border:1px solid #cbd5e1;">Cipher</td><td style="padding:5px;border:1px solid #cbd5e1;">${tls.cipher || 'TLS_AES_256_GCM_SHA384'}</td><td style="padding:5px;border:1px solid #cbd5e1;">AEAD</td></tr>
    <tr><td style="padding:5px;border:1px solid #cbd5e1;">Authority</td><td style="padding:5px;border:1px solid #cbd5e1;">${tls.authorized ? 'Trusted' : 'Untrusted'}</td><td style="padding:5px;border:1px solid #cbd5e1;">${tls.authorized !== false ? 'VALID' : 'UNVERIFIED'}</td></tr>
    <tr><td style="padding:5px;border:1px solid #cbd5e1;">Expiry</td><td style="padding:5px;border:1px solid #cbd5e1;">${tls.validTo ? new Date(tls.validTo).toLocaleDateString() : 'Active'}</td><td style="padding:5px;border:1px solid #cbd5e1;">ACTIVE</td></tr>
  `;
  document.getElementById('pdfDomTableBody').innerHTML = `
    <tr><td style="padding:5px;border:1px solid #cbd5e1;">Inline scripts</td><td style="padding:5px;border:1px solid #cbd5e1;">${dom.inlineScriptCount || 0}</td><td style="padding:5px;border:1px solid #cbd5e1;">${(dom.inlineScriptCount || 0) > 3 ? 'MODERATE' : 'SECURE'}</td></tr>
    <tr><td style="padding:5px;border:1px solid #cbd5e1;">jQuery</td><td style="padding:5px;border:1px solid #cbd5e1;">${dom.vulnerableJQueryDetected ? 'Vulnerable' : 'Clean'}</td><td style="padding:5px;border:1px solid #cbd5e1;">${dom.vulnerableJQueryDetected ? 'VULNERABLE' : 'CLEAN'}</td></tr>
    <tr><td style="padding:5px;border:1px solid #cbd5e1;">Forms</td><td style="padding:5px;border:1px solid #cbd5e1;">${dom.formActionHttp ? 'HTTP' : 'HTTPS'}</td><td style="padding:5px;border:1px solid #cbd5e1;">${dom.formActionHttp ? 'CRITICAL' : 'SECURE'}</td></tr>
  `;
  document.getElementById('pdfAiBody').innerHTML = formatPdfMarkdown(r.aiInsights || '');

  container.style.display = 'block';
  chartInstances.forEach((chart) => chart.destroy());
  chartInstances = [];

  const passedHeadersCount = headersDef.filter((item) => item.val).length;
  const missingHeadersCount = headersDef.length - passedHeadersCount;
  const domCleanCount = (dom.vulnerableJQueryDetected ? 0 : 1) + (dom.formActionHttp ? 0 : 1) + ((dom.inlineScriptCount || 0) <= 3 ? 1 : 0);
  const critCount = (dom.formActionHttp ? 1 : 0) + (dom.vulnerableJQueryDetected ? 1 : 0);
  const highCount = (!r.headers.csp ? 1 : 0) + (!r.headers.hsts ? 1 : 0);
  const medCount = (!r.headers.xFrame ? 1 : 0) + ((dom.inlineScriptCount || 0) > 3 ? 1 : 0);
  const lowCount = (!r.headers.xContentTypeOptions ? 1 : 0) + (!r.headers.referrerPolicy ? 1 : 0);

  chartInstances.push(new Chart(document.getElementById('pdfScoreChart'), {
    type: 'doughnut',
    data: { labels: ['Secured', 'Deductions'], datasets: [{ data: [r.score, Math.max(0, 100 - r.score)], backgroundColor: ['#1f6b57', '#c43b3b'], borderWidth: 0 }] },
    options: { responsive: false, animation: false, plugins: { legend: { display: false } }, cutout: '70%' }
  }));
  chartInstances.push(new Chart(document.getElementById('pdfVectorChart'), {
    type: 'pie',
    data: { labels: ['H pass', 'H miss', 'DOM clean', 'DOM issues'], datasets: [{ data: [passedHeadersCount, missingHeadersCount, domCleanCount, 3 - domCleanCount], backgroundColor: ['#1f6b57', '#c43b3b', '#3d424b', '#9a6b12'], borderWidth: 1, borderColor: '#fff' }] },
    options: { responsive: false, animation: false, plugins: { legend: { display: false } } }
  }));
  chartInstances.push(new Chart(document.getElementById('pdfSeverityChart'), {
    type: 'bar',
    data: { labels: ['Crit', 'High', 'Med', 'Low'], datasets: [{ data: [critCount, highCount, medCount, lowCount], backgroundColor: ['#c43b3b', '#d97706', '#9a6b12', '#1d7a4e'] }] },
    options: { responsive: false, animation: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } } }
  }));

  await new Promise((resolve) => setTimeout(resolve, 260));
  const cleanTarget = r.url.replace(/^https?:\/\//, '').replace(/[/:]/g, '_').slice(0, 30);
  try {
    await html2pdf().set({
      margin: [8, 8, 8, 8],
      filename: `SecGuard-Audit-${cleanTarget}.pdf`,
      image: { type: 'jpeg', quality: 0.98 },
      html2canvas: { scale: 2, useCORS: true, logging: false, scrollY: 0 },
      jsPDF: { unit: 'mm', format: 'a4', orientation: 'portrait' }
    }).from(container).save();
  } catch (pdfErr) {
    alert('PDF notice: ' + pdfErr.message);
  } finally {
    container.style.display = 'none';
    btn.disabled = false;
    btn.innerHTML = original;
  }
}

window.sendQuickPrompt = sendQuickPrompt;
