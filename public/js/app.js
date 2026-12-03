(function () {
  const STORAGE = {
    THEME: 'secguard_theme',
    SIDEBAR: 'secguard_sidebar_collapsed',
    RECENT_TARGETS: 'secguard_recent_targets',
    COPILOT_THREADS: 'secguard_copilot_threads',
    SCAN_MODE: 'secguard_scan_mode'
  };

  const PIPELINE_DEFAULTS = [
    { key: 'validation', label: 'Target Validation', icon: 'shield-check' },
    { key: 'tls', label: 'Network & TLS', icon: 'lock' },
    { key: 'headers', label: 'HTTP Headers', icon: 'server' },
    { key: 'dom', label: 'DOM & Scripts', icon: 'code' },
    { key: 'scoring', label: 'Deterministic Score', icon: 'calculator' },
    { key: 'ai', label: 'AI Analysis', icon: 'sparkles' }
  ];

  const state = {
    route: 'overview',
    theme: localStorage.getItem(STORAGE.THEME) || 'light',
    scanMode: localStorage.getItem(STORAGE.SCAN_MODE) || 'async',
    health: null,
    session: null,
    history: [],
    persistenceMode: 'unknown',
    activeAudit: null,
    notifications: [],
    threads: loadThreads(),
    activeThreadId: null,
    charts: {},
    pdfCharts: []
  };

  function loadThreads() {
    try {
      const parsed = JSON.parse(localStorage.getItem(STORAGE.COPILOT_THREADS) || '[]');
      if (Array.isArray(parsed) && parsed.length > 0) return parsed;
    } catch (e) {}
    return [createNewThreadObject('Initial Consultation')];
  }

  function createNewThreadObject(title = 'Security Consultation') {
    return {
      id: 'thread_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6),
      title,
      createdAt: new Date().toISOString(),
      messages: [
        {
          role: 'assistant',
          content: 'Ready to assist with security header hardening, TLS posture, DOM AST findings, and framework-specific remediation patches. Run or select an audit to ground responses in live telemetry.',
          source: 'system',
          model: 'copilot-ready',
          citations: []
        }
      ]
    };
  }

  function saveThreads() {
    try {
      localStorage.setItem(STORAGE.COPILOT_THREADS, JSON.stringify(state.threads.slice(0, 15)));
    } catch (e) {}
  }

  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;');
  }

  function hydrateIcons(root = document) {
    root.querySelectorAll('[data-icon]').forEach((el) => {
      const name = el.getAttribute('data-icon');
      const size = Number(el.getAttribute('data-size')) || 16;
      el.innerHTML = window.lucideIcon(name, size);
    });
  }

  function addNotification(title, detail, level = 'info') {
    state.notifications.unshift({
      id: Date.now() + Math.random(),
      title,
      detail,
      level,
      time: new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })
    });
    if (state.notifications.length > 20) state.notifications.length = 20;
    renderNotifications();
  }

  function renderNotifications() {
    const dot = document.getElementById('notifDot');
    const list = document.getElementById('notifList');
    if (state.notifications.length > 0) {
      dot.classList.add('has-items');
      list.innerHTML = state.notifications.slice(0, 8).map((n) => `
        <div class="config-row" style="flex-direction:column;align-items:flex-start;gap:2px;">
          <div style="display:flex;justify-content:space-between;width:100%;font-weight:600;font-size:12px;">
            <span>${escapeHtml(n.title)}</span>
            <span style="color:var(--text-muted);font-weight:400;">${escapeHtml(n.time)}</span>
          </div>
          <div style="font-size:11.5px;color:var(--text-secondary);">${escapeHtml(n.detail)}</div>
        </div>
      `).join('');
    } else {
      dot.classList.remove('has-items');
      list.innerHTML = '<div style="font-size:12px;color:var(--text-secondary);padding:6px;">No recent notifications.</div>';
    }
  }

  // ==================== THEME & LAYOUT ====================
  function applyTheme(theme) {
    state.theme = theme === 'dark' ? 'dark' : 'light';
    document.documentElement.setAttribute('data-theme', state.theme);
    localStorage.setItem(STORAGE.THEME, state.theme);

    const iconWrap = document.getElementById('themeIconWrap');
    if (iconWrap) {
      iconWrap.setAttribute('data-icon', state.theme === 'dark' ? 'sun' : 'moon');
      iconWrap.innerHTML = window.lucideIcon(state.theme === 'dark' ? 'sun' : 'moon', 16);
    }

    const sel = document.getElementById('settingsThemeSelect');
    if (sel) sel.value = state.theme;

    renderOverviewCharts();
    if (state.activeAudit) {
      fetchTargetDrift(state.activeAudit.url);
    }
  }

  function initSidebarAndPopovers() {
    const sidebar = document.getElementById('sidebar');
    const backdrop = document.getElementById('mobileBackdrop');

    if (localStorage.getItem(STORAGE.SIDEBAR) === '1') {
      sidebar.classList.add('collapsed');
    }

    document.getElementById('sidebarCollapseBtn').addEventListener('click', () => {
      sidebar.classList.add('collapsed');
      localStorage.setItem(STORAGE.SIDEBAR, '1');
    });

    document.getElementById('sidebarExpandBtn').addEventListener('click', () => {
      sidebar.classList.remove('collapsed');
      localStorage.setItem(STORAGE.SIDEBAR, '0');
    });

    document.getElementById('mobileMenuBtn').addEventListener('click', () => {
      sidebar.classList.add('mobile-open');
      backdrop.classList.add('open');
    });

    backdrop.addEventListener('click', () => {
      sidebar.classList.remove('mobile-open');
      backdrop.classList.remove('open');
    });

    // Popovers
    const popovers = [
      { btn: 'healthBtn', menu: 'healthPopover' },
      { btn: 'notifBtn', menu: 'notifPopover' },
      { btn: 'userBtn', menu: 'userPopover' }
    ];

    popovers.forEach(({ btn, menu }) => {
      document.getElementById(btn).addEventListener('click', (e) => {
        e.stopPropagation();
        const target = document.getElementById(menu);
        const wasOpen = target.classList.contains('open');
        document.querySelectorAll('.popover-menu').forEach((m) => m.classList.remove('open'));
        if (!wasOpen) target.classList.add('open');
      });
    });

    document.addEventListener('click', (e) => {
      if (!e.target.closest('.popover-anchor')) {
        document.querySelectorAll('.popover-menu').forEach((m) => m.classList.remove('open'));
      }
    });
  }

  // ==================== ROUTING ====================
  function navigateTo(route) {
    const validRoutes = [
      'overview', 'website-audit', 'repository-audit',
      'vulnerabilities', 'copilot',
      'history', 'reports', 'settings'
    ];
    const targetRoute = validRoutes.includes(route) ? route : 'overview';
    state.route = targetRoute;

    if (location.hash.replace('#', '') !== targetRoute) {
      history.replaceState(null, '', '#' + targetRoute);
    }

    document.querySelectorAll('.view-panel').forEach((panel) => {
      panel.classList.toggle('active', panel.id === 'view-' + targetRoute);
    });

    let sectionName = 'Workspace';
    let pageTitle = 'Overview';

    document.querySelectorAll('.nav-item').forEach((item) => {
      const match = item.dataset.route === targetRoute;
      item.classList.toggle('active', match);
      if (match) {
        sectionName = item.dataset.section || 'Workspace';
        pageTitle = item.dataset.title || targetRoute;
      }
    });

    document.getElementById('crumbSection').textContent = sectionName;
    document.getElementById('crumbPage').textContent = pageTitle;

    // Close mobile sidebar on navigate
    document.getElementById('sidebar').classList.remove('mobile-open');
    document.getElementById('mobileBackdrop').classList.remove('open');

    if (targetRoute === 'overview') renderOverview();
    if (targetRoute === 'vulnerabilities') renderVulnerabilitiesExplorer();
    if (targetRoute === 'copilot') renderCopilotWorkspace();
    if (targetRoute === 'history') renderHistoryTable();
    if (targetRoute === 'reports') renderReportsView();
    if (targetRoute === 'settings') renderSettingsDiagnostics();
  }

  // ==================== API HEALTH & SESSION ====================
  async function loadSystemHealth() {
    try {
      const res = await fetch('/api/health');
      const data = await res.json();
      state.health = data;

      const dot = document.getElementById('healthOverallDot');
      const txt = document.getElementById('healthOverallText');
      if (data.status === 'ok') {
        dot.className = `status-dot${data.mongo && data.redis ? '' : ' warn'}`;
        txt.textContent = !data.mongo ? 'Standalone Mode' : data.redis ? 'All Systems Online' : 'In-memory async mode';
      } else {
        dot.className = 'status-dot error';
        txt.textContent = 'Degraded';
      }

      const items = [
        { label: 'Express API Gateway', ok: data.status === 'ok', detail: 'Online' },
        { label: 'MongoDB Atlas', ok: Boolean(data.mongo), detail: data.mongo ? 'Connected' : 'Offline (Session memory active)' },
        { label: 'Redis / BullMQ Queue', ok: Boolean(data.redis), detail: data.redis ? 'Connected' : 'In-memory async fallback' },
        { label: 'Gemini AI Engine', ok: Boolean(data.geminiConfigured), detail: data.geminiConfigured ? data.geminiModel : 'Rule-based fallback active' }
      ];

      const html = items.map((item) => `
        <div class="config-row">
          <span style="font-weight:500;">${escapeHtml(item.label)}</span>
          <span class="badge ${item.ok ? 'badge-success' : 'badge-warning'}">${escapeHtml(item.detail)}</span>
        </div>
      `).join('');

      document.getElementById('healthDetailsList').innerHTML = html;
      renderSettingsDiagnostics();
    } catch (err) {
      document.getElementById('healthOverallDot').className = 'status-dot error';
      document.getElementById('healthOverallText').textContent = 'API Unreachable';
    }
  }

  async function loadUserSession() {
    try {
      const res = await fetch('/api/user/session');
      if (!res.ok) return;
      const data = await res.json();
      state.session = data;

      document.getElementById('sidebarUserEmail').textContent = data.email || 'developer@secguard.ai';
      document.getElementById('sidebarUserTier').textContent = `${data.tier || 'Developer Pro'} · ${data.scansToday || 0} scans`;
      document.getElementById('topUserTier').textContent = data.tier || 'Developer Pro';
      document.getElementById('userPopoverDetails').innerHTML = `
        <div class="config-row"><span>Identity</span><span class="mono" style="font-size:11.5px;">${escapeHtml(data.email)}</span></div>
        <div class="config-row"><span>Tier</span><span class="badge badge-primary">${escapeHtml(data.tier)}</span></div>
        <div class="config-row"><span>Scans Today</span><span class="mono">${Number(data.scansToday || 0)}</span></div>
      `;
    } catch (e) {}
  }

  async function loadAuditHistory() {
    try {
      const res = await fetch('/api/audit/history');
      const modeHeader = res.headers.get('X-Persistence-Mode');
      if (modeHeader) state.persistenceMode = modeHeader;
      if (!res.ok) {
        state.history = [];
        return;
      }
      const data = await res.json();
      state.history = Array.isArray(data) ? data : [];

      if (!state.activeAudit && state.history.length > 0) {
        const latest = state.history[0];
        if (latest.headers && latest.domAnalysis) {
          state.activeAudit = latest;
          renderAuditReport(latest);
        } else if (latest._id) {
          await inspectAuditById(latest._id, false);
        }
      }
    } catch (err) {
      state.history = [];
    }
    updateVulnNavBadge();
    renderOverview();
    renderHistoryTable();
    renderVulnerabilitiesExplorer();
    renderReportsView();
  }

  function updateVulnNavBadge() {
    const findings = collectAggregatedFindings();
    document.getElementById('navVulnBadge').textContent = String(findings.length);
  }

  // ==================== HELPERS ====================
  function getGradeBadgeClass(grade) {
    if (grade === 'A') return 'badge-success';
    if (grade === 'B') return 'badge-info';
    if (grade === 'C') return 'badge-warning';
    return 'badge-critical';
  }

  function getSeverityBadgeClass(severity) {
    const s = (severity || '').toLowerCase();
    if (s === 'critical') return 'badge-critical';
    if (s === 'high') return 'badge-warning';
    if (s === 'medium') return 'badge-info';
    return 'badge-neutral';
  }

  function getValidationBadge(status) {
    switch (status) {
      case 'verified':
        return '<span class="badge badge-success">Verified Finding</span>';
      case 'potential':
        return '<span class="badge badge-info">Potential Weakness</span>';
      case 'simulated':
        return '<span class="badge badge-warning">Simulated Telemetry</span>';
      case 'failed':
        return '<span class="badge badge-critical">Failed Check</span>';
      default:
        return '<span class="badge badge-neutral">Unavailable</span>';
    }
  }

  function formatTimestamp(ts) {
    if (!ts) return '--';
    try {
      return new Date(ts).toLocaleString([], {
        month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'
      });
    } catch (e) {
      return String(ts);
    }
  }

  function collectAggregatedFindings() {
    if (state.activeAudit && Array.isArray(state.activeAudit.structuredFindings)) {
      return state.activeAudit.structuredFindings.map((f) => ({
        ...f,
        targetUrl: state.activeAudit.url,
        timestamp: state.activeAudit.timestamp
      }));
    }
    const items = [];
    state.history.forEach((audit) => {
      if (Array.isArray(audit.structuredFindings)) {
        audit.structuredFindings.forEach((f) => {
          items.push({ ...f, targetUrl: audit.url, timestamp: audit.timestamp });
        });
      }
    });
    return items;
  }

  // ==================== OVERVIEW DASHBOARD ====================
  function renderOverview() {
    const audits = state.history;
    const latest = state.activeAudit || audits[0] || null;
    const allFindings = [];
    const seenUrls = new Set();

    audits.forEach((a) => {
      seenUrls.add(a.normalizedUrl || a.url);
      if (Array.isArray(a.structuredFindings)) {
        a.structuredFindings.forEach((f) => allFindings.push({ ...f, targetUrl: a.url, timestamp: a.timestamp }));
      }
    });
    if (allFindings.length === 0 && latest && Array.isArray(latest.structuredFindings)) {
      latest.structuredFindings.forEach((f) => allFindings.push({ ...f, targetUrl: latest.url, timestamp: latest.timestamp }));
      seenUrls.add(latest.normalizedUrl || latest.url);
    }

    const latestScore = latest ? (latest.score ?? latest.securityScore) : null;
    document.getElementById('kpiScore').textContent = latestScore !== null ? `${latestScore}/100` : '--';
    const deltaEl = document.getElementById('kpiScoreDelta');
    if (latest && typeof latest.deltaScore === 'number' && latest.trend !== 'baseline') {
      deltaEl.textContent = `${latest.deltaScore > 0 ? '+' : ''}${latest.deltaScore}`;
      deltaEl.className = 'badge ' + (latest.deltaScore >= 0 ? 'badge-success' : 'badge-critical');
    } else if (latest) {
      deltaEl.textContent = `Grade ${latest.grade || '--'}`;
      deltaEl.className = 'badge ' + getGradeBadgeClass(latest.grade);
    } else {
      deltaEl.textContent = 'No scans';
      deltaEl.className = 'badge badge-neutral';
    }
    document.getElementById('kpiScoreMeta').textContent = latest ? latest.url : 'Run an audit to measure posture';

    const activeFindings = latest && Array.isArray(latest.structuredFindings) ? latest.structuredFindings : allFindings;
    const critHigh = activeFindings.filter((f) => ['critical', 'high'].includes((f.severity || '').toLowerCase())).length;

    document.getElementById('kpiTotalFindings').textContent = String(activeFindings.length);
    document.getElementById('kpiTotalFindingsMeta').textContent = latest ? `On ${latest.url.replace(/^https?:\/\//, '')}` : 'Across audited targets';
    document.getElementById('kpiCritHigh').textContent = String(critHigh);
    document.getElementById('kpiCritHighBadge').className = 'badge ' + (critHigh > 0 ? 'badge-critical' : 'badge-success');
    document.getElementById('kpiCritHighBadge').textContent = critHigh > 0 ? 'Action Needed' : 'Clear';

    document.getElementById('kpiCompletedAudits').textContent = String(audits.length);
    const pBadge = document.getElementById('kpiPersistenceBadge');
    pBadge.textContent = state.persistenceMode === 'mongodb' ? 'MongoDB' : (state.persistenceMode === 'session-memory' ? 'Session' : 'Ready');
    pBadge.className = 'badge ' + (state.persistenceMode === 'mongodb' ? 'badge-success' : 'badge-neutral');

    document.getElementById('kpiCoverage').textContent = latest ? '100%' : '0%';
    document.getElementById('kpiTargetsCount').textContent = String(seenUrls.size);
    document.getElementById('kpiTargetsMeta').textContent = seenUrls.size > 0 ? Array.from(seenUrls).slice(0, 2).map((u) => u.replace(/^https?:\/\//, '')).join(', ') : 'No targets scanned yet';

    renderOverviewConfigList(latest);
    renderOverviewRecentActivity(audits);
    renderOverviewAttention(activeFindings, latest);
    renderOverviewWebsites(audits);
    renderOverviewCharts();
  }

  function renderOverviewConfigList(latest) {
    const el = document.getElementById('overviewConfigList');
    if (!latest || !latest.headers) {
      el.innerHTML = '<div class="empty-state"><div class="empty-desc">Run a website audit to populate header, TLS, DOM, and JavaScript controls.</div></div>';
      return;
    }
    const h = latest.headers || {};
    const d = latest.domAnalysis || {};
    const js = d.javascriptAnalysis || {};
    const rows = [
      { label: 'Content-Security-Policy', ok: Boolean(h.csp) },
      { label: 'Strict-Transport-Security', ok: Boolean(h.hsts) },
      { label: 'X-Frame-Options', ok: Boolean(h.xFrame) },
      { label: 'X-Content-Type-Options', ok: Boolean(h.xContentTypeOptions) },
      { label: 'TLS Trust Chain', ok: !(h.tls && h.tls.authorized === false) },
      { label: 'DOM Script & Form Hygiene', ok: !d.vulnerableJQueryDetected && !d.formActionHttp && !d.possibleExposedSecret },
      {
        label: 'JavaScript Source Review',
        ok: js.status === 'complete'
          && !(js.dynamicCodeExecutionCount || 0)
          && !(js.unsafeDomSinkCount || 0)
          && !(js.insecureHttpReferenceCount || 0)
          && !(js.hardcodedCredentialCount || 0)
      }
    ];
    el.innerHTML = rows.map((r) => `
      <div class="config-row">
        <span>${escapeHtml(r.label)}</span>
        <span class="badge ${r.ok ? 'badge-success' : 'badge-critical'}">${r.ok ? 'Configured' : 'Gap'}</span>
      </div>
    `).join('');
  }

  function renderOverviewRecentActivity(audits) {
    const el = document.getElementById('overviewRecentList');
    if (!audits || audits.length === 0) {
      el.innerHTML = `
        <div class="empty-state">
          <div class="empty-desc">No audits executed in this session yet.</div>
          <button type="button" class="btn btn-primary btn-sm" onclick="window.secguardNav('website-audit')">Run First Audit</button>
        </div>
      `;
      return;
    }
    el.innerHTML = audits.slice(0, 5).map((a) => {
      const score = a.score ?? a.securityScore;
      return `
        <div class="config-row" style="cursor:pointer;" onclick="window.secguardInspect('${escapeHtml(a._id || a.auditId)}')">
          <div style="min-width:0;">
            <div class="mono" style="font-size:12px;font-weight:600;white-space:nowrap;overflow:hidden;text-overflow:ellipsis;">${escapeHtml(a.url.replace(/^https?:\/\//, ''))}</div>
            <div style="font-size:11px;color:var(--text-secondary);">${formatTimestamp(a.timestamp)}</div>
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            <span class="mono" style="font-weight:600;">${score}</span>
            <span class="badge ${getGradeBadgeClass(a.grade)}">${escapeHtml(a.grade || '--')}</span>
          </div>
        </div>
      `;
    }).join('');
  }

  function renderOverviewAttention(findings, latest) {
    const el = document.getElementById('overviewAttentionList');
    if (!findings || findings.length === 0) {
      el.innerHTML = `<div class="empty-state"><div class="empty-desc">${latest ? 'No findings detected on latest scan.' : 'Audit a domain to identify prioritized security gaps.'}</div></div>`;
      return;
    }
    const order = { critical: 0, high: 1, medium: 2, low: 3 };
    const sorted = findings.slice().sort((a, b) => (order[a.severity] ?? 9) - (order[b.severity] ?? 9)).slice(0, 5);
    el.innerHTML = sorted.map((f) => `
      <div class="config-row">
        <div style="min-width:0;">
          <div style="font-weight:600;font-size:12.5px;">${escapeHtml(f.title)}</div>
          <div style="font-size:11px;color:var(--text-secondary);">${escapeHtml(f.category)} · ${(f.references || []).slice(0, 2).join(', ')}</div>
        </div>
        <div style="display:flex;align-items:center;gap:6px;">
          <span class="badge ${getSeverityBadgeClass(f.severity)}">${escapeHtml((f.severity || 'info').toUpperCase())}</span>
          ${getValidationBadge(f.validationStatus)}
        </div>
      </div>
    `).join('');
  }

  function renderOverviewWebsites(audits) {
    const el = document.getElementById('overviewWebsitesList');
    const byUrl = new Map();
    audits.forEach((a) => {
      const key = a.normalizedUrl || a.url;
      if (!byUrl.has(key)) byUrl.set(key, a);
    });
    const list = Array.from(byUrl.values()).slice(0, 5);
    if (list.length === 0) {
      el.innerHTML = '<div class="empty-state"><div class="empty-desc">No audited websites recorded yet.</div></div>';
      return;
    }
    el.innerHTML = list.map((a) => `
      <div class="config-row">
        <span class="mono" style="font-size:12px;">${escapeHtml(a.url.replace(/^https?:\/\//, ''))}</span>
        <div style="display:flex;align-items:center;gap:6px;">
          <span class="badge ${getGradeBadgeClass(a.grade)}">${a.score ?? a.securityScore}/100</span>
          <button type="button" class="btn btn-secondary btn-sm" onclick="window.secguardRunTarget('${escapeHtml(a.url)}')">Rescan</button>
        </div>
      </div>
    `).join('');
  }

  function getChartColors() {
    const isDark = state.theme === 'dark';
    return {
      text: isDark ? '#A5A8B8' : '#525461',
      grid: isDark ? 'rgba(243, 243, 243, 0.08)' : 'rgba(25, 26, 35, 0.08)',
      line: isDark ? '#B9FF66' : '#191A23',
      lineFill: isDark ? 'rgba(185, 255, 102, 0.16)' : 'rgba(185, 255, 102, 0.35)',
      pointBg: '#B9FF66',
      pointBorder: '#191A23',
      barPrimary: isDark ? '#B9FF66' : '#191A23',
      barSecondary: isDark ? '#F3F3F3' : '#B9FF66',
      barTertiary: isDark ? '#6B7280' : '#525461'
    };
  }

  function destroyChart(key) {
    if (state.charts[key]) {
      state.charts[key].destroy();
      delete state.charts[key];
    }
  }

  function renderOverviewCharts() {
    if (typeof Chart === 'undefined') return;
    const colors = getChartColors();
    const audits = state.history.slice().reverse();

    // 1. Trend Chart
    destroyChart('trend');
    const trendCanvas = document.getElementById('overviewTrendChart');
    if (trendCanvas) {
      const labels = audits.length > 0
        ? audits.map((a) => a.url.replace(/^https?:\/\//, '').slice(0, 18))
        : ['No data'];
      const values = audits.length > 0
        ? audits.map((a) => a.score ?? a.securityScore)
        : [0];
      state.charts.trend = new Chart(trendCanvas, {
        type: 'line',
        data: {
          labels,
          datasets: [{
            label: 'Security Score',
            data: values,
            borderColor: colors.line,
            backgroundColor: colors.lineFill,
            fill: true,
            tension: 0.3,
            pointRadius: audits.length > 0 ? 5 : 0,
            pointBackgroundColor: colors.pointBg,
            pointBorderColor: colors.pointBorder,
            pointBorderWidth: 1.5
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            y: { min: 0, max: 100, ticks: { color: colors.text }, grid: { color: colors.grid } },
            x: { ticks: { color: colors.text, maxRotation: 0 }, grid: { display: false } }
          }
        }
      });
    }

    // 2. Severity Donut
    destroyChart('severity');
    const sevCanvas = document.getElementById('overviewSeverityChart');
    const latest = state.activeAudit || state.history[0] || null;
    const findings = latest && Array.isArray(latest.structuredFindings) ? latest.structuredFindings : [];
    const counts = {
      critical: findings.filter((f) => f.severity === 'critical').length,
      high: findings.filter((f) => f.severity === 'high').length,
      medium: findings.filter((f) => f.severity === 'medium').length,
      low: findings.filter((f) => f.severity === 'low').length
    };
    document.getElementById('severityTotalPill').textContent = `${findings.length} findings`;
    if (sevCanvas) {
      const hasAny = counts.critical + counts.high + counts.medium + counts.low > 0;
      state.charts.severity = new Chart(sevCanvas, {
        type: 'doughnut',
        data: {
          labels: hasAny ? ['Critical', 'High', 'Medium', 'Low'] : ['No Findings'],
          datasets: [{
            data: hasAny ? [counts.critical, counts.high, counts.medium, counts.low] : [1],
            backgroundColor: hasAny ? ['#EF4444', '#F59E0B', '#38BDF8', '#B9FF66'] : ['rgba(148, 163, 184, 0.25)'],
            borderWidth: 0
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          cutout: '68%',
          plugins: {
            legend: { position: 'bottom', labels: { color: colors.text, boxWidth: 10, padding: 12 } }
          }
        }
      });
    }

    // 3. Category Comparison Bar
    destroyChart('category');
    const catCanvas = document.getElementById('overviewCategoryChart');
    if (catCanvas) {
      let headerPct = 0;
      let tlsPct = 0;
      let domPct = 0;
      if (latest && latest.headers) {
        const h = latest.headers;
        const d = latest.domAnalysis || {};
        const hKeys = ['csp', 'hsts', 'xFrame', 'xContentTypeOptions', 'referrerPolicy', 'permissionsPolicy'];
        headerPct = Math.round((hKeys.filter((k) => h[k]).length / hKeys.length) * 100);
        tlsPct = h.tls ? (h.tls.authorized === false ? 50 : 100) : 0;
        const domChecks = [
          !d.vulnerableJQueryDetected,
          !d.formActionHttp,
          !d.possibleExposedSecret,
          (d.inlineScriptCount || 0) <= 3,
          !(d.javascriptAnalysis || {}).dynamicCodeExecutionCount,
          !(d.javascriptAnalysis || {}).unsafeDomSinkCount,
          !(d.javascriptAnalysis || {}).insecureHttpReferenceCount
        ];
        domPct = Math.round((domChecks.filter(Boolean).length / domChecks.length) * 100);
      }
      state.charts.category = new Chart(catCanvas, {
        type: 'bar',
        data: {
          labels: ['HTTP Headers', 'TLS & Crypto', 'Client DOM'],
          datasets: [{
            label: 'Control Pass %',
            data: [headerPct, tlsPct, domPct],
            backgroundColor: [colors.barPrimary, colors.barSecondary, colors.barTertiary],
            borderColor: '#191A23',
            borderWidth: 1,
            borderRadius: 6,
            barThickness: 28
          }]
        },
        options: {
          responsive: true,
          maintainAspectRatio: false,
          plugins: { legend: { display: false } },
          scales: {
            y: { min: 0, max: 100, ticks: { color: colors.text }, grid: { color: colors.grid } },
            x: { ticks: { color: colors.text }, grid: { display: false } }
          }
        }
      });
    }
  }

  // ==================== WEBSITE AUDIT & 6-STAGE PIPELINE ====================
  function validateTargetUrl(raw) {
    const val = (raw || '').trim();
    const wrap = document.getElementById('targetInputWrap');
    const msg = document.getElementById('targetValidationMsg');
    if (!val) {
      wrap.classList.remove('invalid');
      msg.className = 'validation-feedback';
      msg.innerHTML = `${window.lucideIcon('info', 13)} <span>Enter a public hostname or URL to scan.</span>`;
      return false;
    }
    try {
      const normalized = /^https?:\/\//i.test(val) ? val : 'https://' + val;
      const u = new URL(normalized);
      if (!u.hostname || !u.hostname.includes('.')) {
        throw new Error('Hostname requires a valid domain');
      }
      wrap.classList.remove('invalid');
      msg.className = 'validation-feedback valid';
      msg.innerHTML = `${window.lucideIcon('check-circle', 13)} <span>Valid target origin: <span class="mono">${escapeHtml(u.origin)}</span></span>`;
      return true;
    } catch (e) {
      wrap.classList.add('invalid');
      msg.className = 'validation-feedback error';
      msg.innerHTML = `${window.lucideIcon('alert-triangle', 13)} <span>Enter a valid domain or URL (e.g. github.com or https://example.com).</span>`;
      return false;
    }
  }

  function renderRecentTargetChips() {
    const container = document.getElementById('recentTargetsWrap');
    try {
      const stored = JSON.parse(localStorage.getItem(STORAGE.RECENT_TARGETS) || '[]');
      const defaults = ['https://github.com', 'https://google.com', 'https://cloudflare.com'];
      const extras = stored.filter((u) => !defaults.includes(u)).slice(0, 3);
      container.innerHTML = extras.map((url) => `
        <button type="button" class="chip-btn preset-chip" data-url="${escapeHtml(url)}">${escapeHtml(url.replace(/^https?:\/\//, ''))}</button>
      `).join('');
      container.querySelectorAll('.preset-chip').forEach((btn) => {
        btn.addEventListener('click', () => {
          document.getElementById('targetInput').value = btn.dataset.url;
          validateTargetUrl(btn.dataset.url);
          dispatchAudit();
        });
      });
    } catch (e) {}
  }

  function saveRecentTarget(url) {
    try {
      const stored = JSON.parse(localStorage.getItem(STORAGE.RECENT_TARGETS) || '[]');
      const next = [url, ...stored.filter((u) => u !== url)].slice(0, 8);
      localStorage.setItem(STORAGE.RECENT_TARGETS, JSON.stringify(next));
      renderRecentTargetChips();
    } catch (e) {}
  }

  function renderPipelineStages(stagesData) {
    const grid = document.getElementById('pipelineStagesGrid');
    const stages = stagesData && stagesData.length === 6
      ? stagesData
      : PIPELINE_DEFAULTS.map((d) => ({ ...d, status: 'pending', durationMs: null, detail: 'Pending' }));

    grid.innerHTML = stages.map((st, idx) => {
      const def = PIPELINE_DEFAULTS[idx] || { icon: 'shield', label: st.label };
      const status = st.status || 'pending';
      let iconName = def.icon;
      if (status === 'active') iconName = 'loader';
      else if (status === 'completed') iconName = 'check-circle';
      else if (status === 'warning') iconName = 'alert-triangle';
      else if (status === 'failed') iconName = 'x-circle';

      const dur = typeof st.durationMs === 'number' ? `${st.durationMs}ms` : '--';
      const detail = st.detail || (status === 'pending' ? 'Queued' : status === 'active' ? 'Executing…' : 'Complete');

      return `
        <div class="stage-node ${escapeHtml(status)}">
          <div class="stage-node-top">
            <div class="stage-icon">${window.lucideIcon(iconName, 14)}</div>
            <span class="stage-duration">${escapeHtml(dur)}</span>
          </div>
          <div class="stage-title">${idx + 1}. ${escapeHtml(def.label)}</div>
          <div class="stage-detail" title="${escapeHtml(detail)}">${escapeHtml(detail)}</div>
        </div>
      `;
    }).join('');
  }

  async function dispatchAudit() {
    const raw = document.getElementById('targetInput').value.trim();
    if (!validateTargetUrl(raw)) return;

    const btn = document.getElementById('dispatchBtn');
    const label = document.getElementById('dispatchBtnLabel');
    const statusBadge = document.getElementById('scanStatusBadge');
    const pipelineCard = document.getElementById('pipelineCard');
    const pipeBadge = document.getElementById('pipelineStateBadge');

    btn.disabled = true;
    label.textContent = 'Auditing…';
    statusBadge.className = 'badge badge-primary';
    statusBadge.innerHTML = `${window.lucideIcon('loader', 12)} Scanning`;
    pipelineCard.classList.add('show');
    document.getElementById('pipelineTargetLabel').textContent = raw;
    pipeBadge.className = 'badge badge-primary';
    pipeBadge.textContent = 'Running';

    const initialStages = PIPELINE_DEFAULTS.map((d, i) => ({
      ...d,
      status: i === 0 ? 'active' : 'pending',
      durationMs: null,
      detail: i === 0 ? 'Validating target' : 'Waiting'
    }));
    let displayedStages = initialStages;
    const updatePipelineStages = (stages) => {
      displayedStages = stages;
      renderPipelineStages(stages);
    };
    updatePipelineStages(initialStages);

    const syncMode = state.scanMode === 'sync';

    try {
      const res = await fetch('/api/audit', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: raw, sync: syncMode })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || data.detail || 'Audit dispatch failed');
      }

      let auditResult = null;
      if (data.returnvalue) {
        auditResult = data.returnvalue;
      } else {
        auditResult = await pollAuditJob(data.jobId, raw, updatePipelineStages);
      }

      if (auditResult) {
        if (Array.isArray(auditResult.stages)) {
          updatePipelineStages(auditResult.stages);
        }
        pipeBadge.className = 'badge badge-success';
        pipeBadge.textContent = 'Completed';
        statusBadge.className = 'badge badge-success';
        statusBadge.innerHTML = '<span class="status-dot"></span> Complete';

        saveRecentTarget(auditResult.url);
        state.activeAudit = auditResult;
        document.getElementById('noAuditPlaceholder').style.display = 'none';
        renderAuditReport(auditResult);
        addNotification('Audit Completed', `${auditResult.url} scored ${auditResult.score}/100 (Grade ${auditResult.grade})`);
        await loadAuditHistory();
        await loadUserSession();
      }
    } catch (err) {
      pipeBadge.className = 'badge badge-critical';
      pipeBadge.textContent = 'Failed';
      statusBadge.className = 'badge badge-critical';
      statusBadge.innerHTML = `${window.lucideIcon('x-circle', 12)} Error`;
      const failedStageIndex = displayedStages.findIndex((stage) => stage.status === 'active');
      const errStages = displayedStages.map((stage, idx) =>
        idx === failedStageIndex ? { ...stage, status: 'failed', detail: err.message } : stage
      );
      updatePipelineStages(errStages);
      addNotification('Audit Failed', `${raw}: ${err.message}`, 'error');
    } finally {
      btn.disabled = false;
      label.textContent = 'Dispatch Audit';
    }
  }

  async function runRepositoryAudit() {
    const button = document.getElementById('repositoryScanButton');
    const status = document.getElementById('repositoryScanStatus');
    const results = document.getElementById('repositoryScanResults');
    const repositoryUrl = document.getElementById('repositoryUrlInput').value.trim();

    button.disabled = true;
    status.className = 'repo-scan-status';
    status.textContent = 'Downloading and scanning the public GitHub repository…';
    results.classList.remove('show');

    try {
      const response = await fetch('/api/repository-audit', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json'
        },
        body: JSON.stringify({ repositoryUrl })
      });
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Repository scan failed.');

      renderRepositoryAudit(data.result);
      status.classList.add('success');
      status.textContent = `Scan complete for ${data.result.repository}. Review potential findings below.`;
      results.classList.add('show');
    } catch (error) {
      status.classList.add('error');
      status.textContent = error.message || 'Repository scan failed.';
    } finally {
      button.disabled = false;
    }
  }

  function renderRepositoryAudit(result) {
    const summary = result.summary;
    document.getElementById('repositoryScanTitle').textContent = result.repository;
    document.getElementById('repositoryScanSummary').textContent =
      `${result.source || result.path} · ${summary.findings} potential finding${summary.findings === 1 ? '' : 's'}`;
    document.getElementById('repositoryFilesScanned').textContent = summary.filesScanned;
    document.getElementById('repositoryDependencyCount').textContent = summary.declaredDependencies;
    document.getElementById('repositoryFindingCount').textContent = summary.findings;
    document.getElementById('repositoryScanTimestamp').textContent = new Date(result.scannedAt).toLocaleString();
    document.getElementById('repositoryScanFootnote').textContent = summary.truncated
      ? 'The scan reached a safety limit. Results may be incomplete; narrow the checkout or exclude generated files.'
      : `Read ${Math.round(summary.bytesRead / 1024)} KB across ${summary.packageManifests} package.json manifest${summary.packageManifests === 1 ? '' : 's'}. Findings are heuristic and require manual review.`;

    const body = document.getElementById('repositoryFindingsBody');
    if (result.findings.length === 0) {
      body.innerHTML = '<tr><td colspan="4">No matching patterns found in the scanned files.</td></tr>';
      return;
    }

    const severityClasses = {
      critical: 'badge-critical',
      high: 'badge-warning',
      medium: 'badge-info',
      low: 'badge-neutral'
    };
    body.innerHTML = result.findings.map((finding) => {
      const badgeClass = severityClasses[finding.severity] || 'badge-neutral';
      return `<tr>
        <td><span class="badge ${badgeClass}">${escapeHtml(finding.severity)}</span></td>
        <td><strong>${escapeHtml(finding.title)}</strong><div class="repo-finding-detail">${escapeHtml(finding.description)}</div></td>
        <td><span class="repo-finding-location">${escapeHtml(finding.file)}:${escapeHtml(finding.line)}</span></td>
        <td>${escapeHtml(finding.remediation)}</td>
      </tr>`;
    }).join('');
  }

  async function pollAuditJob(jobId, targetUrl, onProgress) {
    for (let i = 0; i < 80; i++) {
      await new Promise((r) => setTimeout(r, 500));
      let job;
      try {
        const res = await fetch(`/api/audit/${jobId}`);
        if (!res.ok) continue;
        job = await res.json();
      } catch (error) {
        continue;
      }

      if (!job || typeof job !== 'object') continue;
      if (job.progress && Array.isArray(job.progress.stages) && typeof onProgress === 'function') {
        onProgress(job.progress.stages);
      }
      if (job.state === 'completed' && job.returnvalue) {
        return job.returnvalue;
      }
      if (job.state === 'failed') {
        throw new Error(job.failedReason || 'Worker execution failed');
      }

      if (i === 16) {
        const directRes = await fetch('/api/audit/direct', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ url: targetUrl })
        });
        if (directRes.ok) {
          const directData = await directRes.json();
          if (directData.returnvalue) return directData.returnvalue;
        }
      }
    }
    throw new Error('Audit polling timed out');
  }

  // ==================== AUDIT RESULTS REPORT (7 TABS) ====================
  function renderAuditReport(result) {
    if (!result) return;
    document.getElementById('noAuditPlaceholder').style.display = 'none';
    const shell = document.getElementById('auditResultsShell');
    shell.classList.add('show');

    const score = result.score ?? result.securityScore ?? 0;
    const grade = result.grade || '--';
    const radius = 40;
    const circumference = 2 * Math.PI * radius;
    const offset = circumference - (Math.max(0, Math.min(100, score)) / 100) * circumference;

    const ring = document.getElementById('radialProgressCircle');
    ring.style.strokeDasharray = circumference.toFixed(1);
    ring.style.strokeDashoffset = offset.toFixed(1);
    ring.style.stroke = score >= 75 ? '#B9FF66' : score >= 50 ? '#FBBF24' : '#F87171';

    document.getElementById('reportScoreVal').textContent = String(score);
    document.getElementById('reportDomain').textContent = result.url;
    const gradeEl = document.getElementById('reportGradeBadge');
    gradeEl.textContent = `Grade ${grade}`;
    gradeEl.className = 'badge ' + getGradeBadgeClass(grade);

    const anySim = Boolean(result.headers?.isSimulated || result.domAnalysis?.isSimulated);
    const statusEl = document.getElementById('reportStatusBadge');
    statusEl.textContent = anySim ? 'Partial / Simulated Telemetry' : 'Complete · Live Verified';
    statusEl.className = 'badge ' + (anySim ? 'badge-warning' : 'badge-success');

    document.getElementById('reportTimestamp').textContent = formatTimestamp(result.timestamp);

    const hLive = !result.headers?.isSimulated;
    const dLive = !result.domAnalysis?.isSimulated;
    const aiGemini = result.aiSource === 'gemini';
    document.getElementById('reportEvidencePills').innerHTML = `
      <span class="badge ${hLive ? 'badge-success' : 'badge-warning'}">${hLive ? 'Live HTTP/TLS Probe' : 'Simulated HTTP/TLS Fallback'}</span>
      <span class="badge ${dLive ? 'badge-success' : 'badge-warning'}">${dLive ? 'Live DOM AST' : 'Simulated DOM Fallback'}</span>
      <span class="badge ${aiGemini ? 'badge-primary' : 'badge-neutral'}">${aiGemini ? 'Gemini AI Analysis' : 'Rule-Based AI Fallback'}</span>
    `;

    // Overview Tab Deductions
    const deductions = result.deductions || [];
    document.getElementById('deductionCountBadge').textContent = `${deductions.length} deductions`;
    document.getElementById('overviewDeductionsBody').innerHTML = deductions.length > 0
      ? `<div class="config-list">${deductions.map((d) => `
          <div class="config-row">
            <div>
              <div style="font-weight:600;">${escapeHtml(d.item || d.reason)}</div>
              <div style="font-size:12px;color:var(--text-secondary);">${escapeHtml(d.reason)}</div>
            </div>
            <span class="badge badge-critical">-${d.penalty ?? d.points ?? 0} pts</span>
          </div>
        `).join('')}</div>`
      : '<div class="config-row"><span>No deterministic score deductions triggered.</span><span class="badge badge-success">100/100</span></div>';

    fetchTargetDrift(result.url);

    // HTTP Security Tab
    const h = result.headers || {};
    const hv = h.headerValues || {};
    const hValidation = h.isSimulated ? 'simulated' : 'verified';
    document.getElementById('httpSourceBadge').innerHTML = h.isSimulated
      ? '<span class="badge badge-warning">Simulated Fallback</span>'
      : '<span class="badge badge-success">Live Probe</span>';

    const headerRows = [
      { name: 'Content-Security-Policy', std: 'CSP Level 3', ok: h.csp, val: hv.csp, impact: 'Mitigates XSS and unauthorized script execution' },
      { name: 'Strict-Transport-Security', std: 'RFC 6797', ok: h.hsts, val: hv.hsts, impact: 'Enforces HTTPS and stops SSL stripping' },
      { name: 'X-Frame-Options', std: 'RFC 7034', ok: h.xFrame, val: hv.xFrame, impact: 'Prevents clickjacking / UI redressing' },
      { name: 'X-Content-Type-Options', std: 'FETCH', ok: h.xContentTypeOptions, val: hv.xContentTypeOptions, impact: 'Blocks MIME type sniffing' },
      { name: 'Referrer-Policy', std: 'W3C', ok: h.referrerPolicy, val: hv.referrerPolicy, impact: 'Restricts cross-origin URL leakage' },
      { name: 'Permissions-Policy', std: 'W3C', ok: h.permissionsPolicy, val: hv.permissionsPolicy, impact: 'Restricts camera, mic, geolocation APIs' }
    ];

    document.getElementById('httpHeadersTableBody').innerHTML = headerRows.map((row) => `
      <tr>
        <td><strong class="mono">${row.name}</strong></td>
        <td>${row.std}</td>
        <td><span class="badge ${row.ok ? 'badge-success' : 'badge-critical'}">${row.ok ? 'Present' : 'Missing'}</span></td>
        <td>${row.val ? `<span class="code-inline">${escapeHtml(row.val)}</span>` : '<span style="color:var(--text-muted);">Not emitted</span>'}</td>
        <td>${getValidationBadge(hValidation)}</td>
        <td style="color:var(--text-secondary);">${row.impact}</td>
      </tr>
    `).join('');

    // TLS Tab
    const tls = h.tls || result.ssl || {};
    document.getElementById('tlsSourceBadge').innerHTML = h.isSimulated
      ? '<span class="badge badge-warning">Simulated Fallback</span>'
      : (h.tls ? '<span class="badge badge-success">Live TLS Socket</span>' : '<span class="badge badge-neutral">HTTP Only (No TLS)</span>');

    if (tls && (tls.protocol || tls.cipher)) {
      const authOk = tls.authorized !== false;
      document.getElementById('tlsTelemetryTableBody').innerHTML = `
        <tr><td><strong>Protocol</strong></td><td class="mono">${escapeHtml(tls.protocol || 'TLSv1.3')}</td><td><span class="badge badge-success">Modern</span></td><td>${getValidationBadge(hValidation)}</td></tr>
        <tr><td><strong>Cipher Suite</strong></td><td class="mono">${escapeHtml(tls.cipher || 'TLS_AES_256_GCM_SHA384')}</td><td><span class="badge badge-success">AEAD</span></td><td>${getValidationBadge(hValidation)}</td></tr>
        <tr><td><strong>Trust Authority</strong></td><td>${escapeHtml(tls.issuer || 'Trusted CA')}</td><td><span class="badge ${authOk ? 'badge-success' : 'badge-critical'}">${authOk ? 'Trusted' : 'Untrusted'}</span></td><td>${getValidationBadge(authOk ? hValidation : 'failed')}</td></tr>
        <tr><td><strong>Subject CN</strong></td><td class="mono">${escapeHtml(tls.subject || result.url)}</td><td><span class="badge badge-info">Identity</span></td><td>${getValidationBadge(hValidation)}</td></tr>
        <tr><td><strong>Certificate Expiry</strong></td><td class="mono">${tls.validTo ? escapeHtml(new Date(tls.validTo).toLocaleDateString()) : 'Unavailable'}</td><td><span class="badge ${tls.validTo ? 'badge-success' : 'badge-neutral'}">${tls.validTo ? 'Active' : 'Unknown'}</span></td><td>${getValidationBadge(tls.validTo ? hValidation : 'unavailable')}</td></tr>
      `;
    } else {
      document.getElementById('tlsTelemetryTableBody').innerHTML = '<tr><td colspan="4" style="color:var(--text-secondary);">No TLS handshake telemetry (unencrypted HTTP origin or unavailable).</td></tr>';
    }

    // Client-Side DOM Tab
    const dom = result.domAnalysis || {};
    const js = dom.javascriptAnalysis || {};
    const domVal = dom.isSimulated ? 'simulated' : 'verified';
    document.getElementById('domSourceBadge').innerHTML = dom.isSimulated
      ? '<span class="badge badge-warning">Simulated Fallback</span>'
      : `<span class="badge ${js.status === 'complete' ? 'badge-success' : 'badge-warning'}">Live DOM · JS ${escapeHtml(js.status || 'unavailable')}</span>`;

    document.getElementById('domTelemetryTableBody').innerHTML = `
      <tr><td><strong>Inline Scripts</strong></td><td class="mono">${dom.inlineScriptCount || 0} inline tags</td><td><span class="badge ${(dom.inlineScriptCount || 0) > 3 ? 'badge-warning' : 'badge-success'}">${(dom.inlineScriptCount || 0) > 3 ? 'Moderate' : 'Low'}</span></td><td>${getValidationBadge(dom.inlineScriptCount > 3 && !dom.isSimulated ? 'potential' : domVal)}</td></tr>
      <tr><td><strong>External Scripts</strong></td><td class="mono">${dom.externalScriptCount || 0} scripts (${dom.sriMissingCount || 0} missing SRI)</td><td><span class="badge ${(dom.sriMissingCount || 0) > 0 ? 'badge-info' : 'badge-success'}">${(dom.sriMissingCount || 0) > 0 ? 'SRI Recommended' : 'Good'}</span></td><td>${getValidationBadge(domVal)}</td></tr>
      <tr><td><strong>JavaScript Source Coverage</strong></td><td class="mono">${js.scriptsAnalyzed || 0} inspected · ${js.scriptsSkipped || 0} skipped · ${js.scriptsFailed || 0} failures · ${js.scriptsTruncated || 0} truncated</td><td><span class="badge ${js.status === 'complete' ? 'badge-success' : (dom.isSimulated ? 'badge-warning' : 'badge-info')}">${dom.isSimulated ? 'Unavailable' : escapeHtml(js.status || 'Unavailable')}</span></td><td>${getValidationBadge(dom.isSimulated ? 'simulated' : (js.status === 'complete' ? 'verified' : 'potential'))}</td></tr>
      <tr><td><strong>Dynamic Code Evaluation</strong></td><td>${js.dynamicCodeExecutionCount || 0} eval()/new Function() pattern(s)</td><td><span class="badge ${(js.dynamicCodeExecutionCount || 0) > 0 ? 'badge-warning' : 'badge-success'}">${(js.dynamicCodeExecutionCount || 0) > 0 ? 'Review' : 'None found'}</span></td><td>${getValidationBadge((js.dynamicCodeExecutionCount || 0) > 0 ? 'potential' : domVal)}</td></tr>
      <tr><td><strong>HTML-Writing DOM Sinks</strong></td><td>${js.unsafeDomSinkCount || 0} sink pattern(s)</td><td><span class="badge ${(js.unsafeDomSinkCount || 0) > 0 ? 'badge-warning' : 'badge-success'}">${(js.unsafeDomSinkCount || 0) > 0 ? 'Review data flow' : 'None found'}</span></td><td>${getValidationBadge((js.unsafeDomSinkCount || 0) > 0 ? 'potential' : domVal)}</td></tr>
      <tr><td><strong>Plain HTTP References</strong></td><td>${js.insecureHttpReferenceCount || 0} URL literal(s)</td><td><span class="badge ${(js.insecureHttpReferenceCount || 0) > 0 ? 'badge-warning' : 'badge-success'}">${(js.insecureHttpReferenceCount || 0) > 0 ? 'Review' : 'None found'}</span></td><td>${getValidationBadge((js.insecureHttpReferenceCount || 0) > 0 ? 'potential' : domVal)}</td></tr>
      <tr><td><strong>Legacy jQuery (1.x/2.x)</strong></td><td>${dom.vulnerableJQueryDetected ? 'Outdated jQuery detected' : 'None detected'}</td><td><span class="badge ${dom.vulnerableJQueryDetected ? 'badge-critical' : 'badge-success'}">${dom.vulnerableJQueryDetected ? 'Critical' : 'Clean'}</span></td><td>${getValidationBadge(domVal)}</td></tr>
      <tr><td><strong>Form Actions</strong></td><td>${dom.formActionHttp ? `${dom.insecureFormActionCount || 1} HTTP form(s)` : 'HTTPS / Relative only'}</td><td><span class="badge ${dom.formActionHttp ? 'badge-critical' : 'badge-success'}">${dom.formActionHttp ? 'High Risk' : 'Secure'}</span></td><td>${getValidationBadge(domVal)}</td></tr>
      <tr><td><strong>Credential-Like Literal</strong></td><td>${dom.possibleExposedSecret ? 'Potential credential pattern matched (value redacted)' : 'No credential patterns'}</td><td><span class="badge ${dom.possibleExposedSecret ? 'badge-warning' : 'badge-success'}">${dom.possibleExposedSecret ? 'Review' : 'Clean'}</span></td><td>${getValidationBadge(dom.possibleExposedSecret && !dom.isSimulated ? 'potential' : domVal)}</td></tr>
    `;

    const samples = dom.externalScriptsSample || [];
    document.getElementById('domSampleDetails').innerHTML = samples.length > 0
      ? `<div style="font-size:12px;font-weight:600;margin-bottom:6px;">Sample External Script Sources (${samples.length})</div><div style="display:flex;flex-wrap:wrap;gap:6px;">${samples.map((s) => `<span class="code-inline">${escapeHtml(s)}</span>`).join('')}</div>`
      : '<span style="font-size:12px;color:var(--text-secondary);">No external script URLs captured in sample.</span>';

    // Vulnerabilities Tab
    const findings = result.structuredFindings || [];
    document.getElementById('tabVulnCount').textContent = String(findings.length);
    document.getElementById('reportFindingsGrid').innerHTML = findings.length > 0
      ? findings.map((f) => renderFindingCardHtml(f, result.url)).join('')
      : '<div class="card"><div class="empty-state"><div class="empty-title">No vulnerabilities flagged</div><div class="empty-desc">All evaluated headers, TLS checks, DOM vectors, and static JavaScript patterns passed.</div></div></div>';

    // AI Remediation Tab
    document.getElementById('aiSourceHeaderBadges').innerHTML = `
      <span class="badge ${aiGemini ? 'badge-primary' : 'badge-neutral'}">${aiGemini ? 'AI-Generated (Gemini)' : 'Rule-Based Fallback'}</span>
      <span class="mono" style="font-size:11.5px;color:var(--text-secondary);">${escapeHtml(result.aiModel || 'deterministic-rule-engine')}</span>
    `;
    document.getElementById('reportAiInsightsBody').innerHTML = window.renderMarkdown(result.aiInsights || 'No AI analysis available.');

    // Technical Evidence Tab
    const evidenceCopy = {
      auditId: result.auditId || result._id,
      url: result.url,
      score,
      grade,
      timestamp: result.timestamp,
      telemetryMeta: result.telemetryMeta,
      headers: result.headers,
      domAnalysis: result.domAnalysis
    };
    document.getElementById('rawTelemetryJson').textContent = JSON.stringify(evidenceCopy, null, 2);

    const stages = result.stages || [];
    document.getElementById('evidenceMetaBody').innerHTML = `
      <div class="config-list">
        <div class="config-row"><span>HTTP Status Code</span><span class="mono">${h.statusCode || '--'}</span></div>
        <div class="config-row"><span>Final Resolved URL</span><span class="mono" style="font-size:11.5px;">${escapeHtml(h.finalUrl || result.url)}</span></div>
        <div class="config-row"><span>Server Header</span><span class="mono">${escapeHtml(h.rawHeaders?.server || 'hidden')}</span></div>
        <div class="config-row"><span>HTML Payload Size</span><span class="mono">${dom.htmlBytes ? `${dom.htmlBytes} bytes` : '--'}</span></div>
        ${stages.map((s) => `
          <div class="config-row">
            <span>${escapeHtml(s.label)}</span>
            <span class="mono">${typeof s.durationMs === 'number' ? s.durationMs + 'ms' : '--'}</span>
          </div>
        `).join('')}
      </div>
    `;

    renderCopilotContextCard();
    renderDrawerContext();
  }

  function renderFindingCardHtml(f, targetUrl) {
    return `
      <div class="finding-card">
        <div class="finding-header">
          <div class="finding-title-wrap">
            <span class="badge ${getSeverityBadgeClass(f.severity)}">${escapeHtml((f.severity || 'info').toUpperCase())}</span>
            <span class="finding-title">${escapeHtml(f.title)}</span>
          </div>
          <div style="display:flex;align-items:center;gap:6px;">
            ${f.penalty ? `<span class="badge badge-neutral">-${f.penalty} pts</span>` : ''}
            ${getValidationBadge(f.validationStatus)}
          </div>
        </div>
        <p style="font-size:13px;color:var(--text-secondary);">${escapeHtml(f.description)}</p>
        <div class="finding-meta-grid">
          <div class="finding-field">
            <div class="finding-field-label">Observed Evidence</div>
            <div class="finding-field-value mono" style="font-size:11.5px;">${escapeHtml(f.evidence)}</div>
          </div>
          <div class="finding-field">
            <div class="finding-field-label">Security Impact</div>
            <div class="finding-field-value">${escapeHtml(f.impact)}</div>
          </div>
        </div>
        <div class="finding-field" style="margin-top:10px;">
          <div class="finding-field-label">Recommended Remediation</div>
          <div class="finding-field-value mono" style="font-size:11.5px;">${escapeHtml(f.remediation)}</div>
        </div>
        <div class="finding-footer">
          <div class="ref-chips">
            <span class="badge badge-neutral">${escapeHtml(f.category || 'Surface')}</span>
            ${(f.references || []).map((r) => `<span class="ref-chip">${escapeHtml(r)}</span>`).join('')}
          </div>
          <button type="button" class="btn btn-secondary btn-sm" onclick="window.secguardAskAboutFinding('${escapeHtml(f.title)}', '${escapeHtml(targetUrl || '')}')">
            ${window.lucideIcon('sparkles', 13)} Ask Copilot
          </button>
        </div>
      </div>
    `;
  }

  async function fetchTargetDrift(url) {
    try {
      const res = await fetch(`/api/audit/history?url=${encodeURIComponent(url)}`);
      const list = res.ok ? await res.json() : [];
      document.getElementById('driftTargetLabel').textContent = url.replace(/^https?:\/\//, '');

      const pts = (Array.isArray(list) && list.length > 0 ? list : [state.activeAudit]).slice().reverse();
      const labels = pts.map((p, idx) => p.timestamp ? new Date(p.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : `#${idx + 1}`);
      const scores = pts.map((p) => p.score ?? p.securityScore ?? 0);

      document.getElementById('driftSummaryText').textContent =
        `${scores.length} snapshot${scores.length > 1 ? 's' : ''}: ${scores.join(' → ')}`;

      destroyChart('reportDrift');
      const canvas = document.getElementById('reportDriftChart');
      const colors = getChartColors();
      if (canvas && typeof Chart !== 'undefined') {
        state.charts.reportDrift = new Chart(canvas, {
          type: 'line',
          data: {
            labels,
            datasets: [{
              label: 'Score',
              data: scores,
              borderColor: colors.line,
              backgroundColor: colors.lineFill,
              fill: true,
              tension: 0.25,
              pointRadius: 4,
              pointBackgroundColor: colors.pointBg,
              pointBorderColor: colors.pointBorder
            }]
          },
          options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: { legend: { display: false } },
            scales: {
              y: { min: 0, max: 100, ticks: { color: colors.text }, grid: { color: colors.grid } },
              x: { ticks: { color: colors.text }, grid: { display: false } }
            }
          }
        });
      }
    } catch (e) {
      document.getElementById('driftSummaryText').textContent = 'Historical drift telemetry unavailable.';
    }
  }

  // ==================== VULNERABILITIES EXPLORER ====================
  function renderVulnerabilitiesExplorer() {
    const query = (document.getElementById('vulnSearchInput').value || '').toLowerCase();
    const sev = document.getElementById('vulnSeverityFilter').value;
    const val = document.getElementById('vulnValidationFilter').value;

    const all = collectAggregatedFindings().filter((f) => {
      if (sev !== 'all' && (f.severity || '').toLowerCase() !== sev) return false;
      if (val !== 'all' && (f.validationStatus || '').toLowerCase() !== val) return false;
      if (query) {
        const hay = `${f.title} ${f.description} ${(f.references || []).join(' ')} ${f.targetUrl || ''}`.toLowerCase();
        if (!hay.includes(query)) return false;
      }
      return true;
    });

    document.getElementById('vulnResultCount').textContent = `${all.length} shown`;
    const grid = document.getElementById('vulnExplorerGrid');
    grid.innerHTML = all.length > 0
      ? all.map((f) => renderFindingCardHtml(f, f.targetUrl)).join('')
      : '<div class="card"><div class="empty-state"><div class="empty-title">No matching findings</div><div class="empty-desc">Run a website audit or adjust your severity and validation filters.</div></div></div>';
  }

  // ==================== AI SECURITY COPILOT ====================
  function getActiveThread() {
    if (!state.activeThreadId || !state.threads.some((t) => t.id === state.activeThreadId)) {
      state.activeThreadId = state.threads[0].id;
    }
    return state.threads.find((t) => t.id === state.activeThreadId);
  }

  function renderCopilotContextCard() {
    const el = document.getElementById('copilotContextCard');
    const a = state.activeAudit;
    if (!a) {
      el.innerHTML = `
        <div style="font-size:12px;color:var(--text-secondary);">
          No active scan selected. Copilot operates in general DevSecOps consultation mode.
        </div>
      `;
      return;
    }
    el.innerHTML = `
      <div style="display:flex;flex-direction:column;gap:6px;">
        <div class="mono" style="font-size:12px;font-weight:600;word-break:break-all;">${escapeHtml(a.url)}</div>
        <div style="display:flex;gap:6px;flex-wrap:wrap;">
          <span class="badge ${getGradeBadgeClass(a.grade)}">${a.score ?? a.securityScore}/100 · Grade ${escapeHtml(a.grade)}</span>
          <span class="badge badge-neutral">${(a.structuredFindings || []).length} findings</span>
        </div>
      </div>
    `;
  }

  function renderDrawerContext() {
    const banner = document.getElementById('drawerContextBanner');
    const a = state.activeAudit;
    banner.innerHTML = a
      ? `Context: <span class="mono" style="color:var(--text);font-weight:600;">${escapeHtml(a.url.replace(/^https?:\/\//, ''))}</span> (${a.score ?? a.securityScore}/100)`
      : 'No active audit context selected. Run a scan or ask general security questions.';
  }

  function renderCopilotMessagesInto(containerEl) {
    const thread = getActiveThread();
    containerEl.innerHTML = thread.messages.map((m) => {
      const isUser = m.role === 'user';
      let badgeHtml = '';
      if (!isUser) {
        if (m.source === 'gemini') {
          badgeHtml = `<span class="badge badge-primary">Gemini AI (${escapeHtml(m.model || 'gemini')})</span>`;
        } else if (m.source === 'rule-based-fallback') {
          badgeHtml = `<span class="badge badge-warning">Rule-Based Fallback</span>`;
        } else if (m.source === 'error') {
          badgeHtml = `<span class="badge badge-critical">Error</span>`;
        } else {
          badgeHtml = `<span class="badge badge-neutral">Copilot Ready</span>`;
        }
      }

      const citationsHtml = (!isUser && Array.isArray(m.citations) && m.citations.length > 0)
        ? `<div class="chat-citations">${m.citations.map((c) => `<span class="ref-chip" title="${escapeHtml(c.detail)}">${escapeHtml(c.label)}</span>`).join('')}</div>`
        : '';

      const detailsHtml = (!isUser && m.source !== 'system' && m.source !== 'error')
        ? `<details class="copilot-details"><summary>Technical Context &amp; Provenance</summary><div style="margin-top:6px;color:var(--text-secondary);">Engine: <span class="mono">${escapeHtml(m.model || 'deterministic')}</span> · Source: ${m.source === 'gemini' ? 'Live Gemini LLM inference grounded on active audit telemetry' : 'Deterministic rule-based DevSecOps template fallback (Gemini key inactive or timed out)'}.</div></details>`
        : '';

      return `
        <div class="chat-turn ${isUser ? 'user' : 'assistant'}">
          <div class="chat-avatar-box">${window.lucideIcon(isUser ? 'user' : 'sparkles', 14)}</div>
          <div class="chat-bubble-box">
            <div class="chat-msg-meta">
              <strong style="font-size:12px;">${isUser ? 'You' : 'SecGuard Copilot'}</strong>
              ${badgeHtml}
            </div>
            <div class="md-content">${isUser ? `<p>${escapeHtml(m.content)}</p>` : window.renderMarkdown(m.content)}</div>
            ${detailsHtml}
            ${citationsHtml}
          </div>
        </div>
      `;
    }).join('');
    containerEl.scrollTop = containerEl.scrollHeight;
  }

  function renderCopilotWorkspace() {
    renderCopilotContextCard();
    const thread = getActiveThread();
    document.getElementById('copilotSessionTitle').textContent = thread.title;

    const listEl = document.getElementById('copilotHistoryList');
    listEl.innerHTML = state.threads.map((t) => `
      <button type="button" class="nav-item ${t.id === thread.id ? 'active' : ''}" data-thread-id="${escapeHtml(t.id)}" style="padding:7px 10px;">
        <span class="nav-icon">${window.lucideIcon('sparkles', 14)}</span>
        <span class="nav-label" style="font-size:12.5px;">${escapeHtml(t.title)}</span>
      </button>
    `).join('');

    listEl.querySelectorAll('[data-thread-id]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeThreadId = btn.dataset.threadId;
        renderCopilotWorkspace();
        renderCopilotMessagesInto(document.getElementById('drawerMessages'));
      });
    });

    renderCopilotMessagesInto(document.getElementById('copilotMessages'));
    renderCopilotMessagesInto(document.getElementById('drawerMessages'));
  }

  async function sendCopilotMessage(rawText) {
    const message = (rawText || '').trim();
    if (!message) return;

    const thread = getActiveThread();
    if (thread.title === 'Initial Consultation' || thread.title === 'Security Consultation') {
      thread.title = message.slice(0, 32) + (message.length > 32 ? '…' : '');
    }

    thread.messages.push({ role: 'user', content: message });
    saveThreads();

    const mainContainer = document.getElementById('copilotMessages');
    const drawerContainer = document.getElementById('drawerMessages');
    renderCopilotWorkspace();

    const loadingHtml = `
      <div class="chat-turn assistant" id="copilotPendingTurn">
        <div class="chat-avatar-box">${window.lucideIcon('loader', 14)}</div>
        <div class="chat-bubble-box"><span style="font-size:13px;color:var(--text-secondary);">Analyzing telemetry and generating response…</span></div>
      </div>
    `;
    mainContainer.insertAdjacentHTML('beforeend', loadingHtml);
    drawerContainer.insertAdjacentHTML('beforeend', loadingHtml);
    mainContainer.scrollTop = mainContainer.scrollHeight;
    drawerContainer.scrollTop = drawerContainer.scrollHeight;

    document.getElementById('copilotSendBtn').disabled = true;
    document.getElementById('drawerSendBtn').disabled = true;
    document.getElementById('copilotModeBadge').textContent = 'Inferencing…';

    try {
      const historyPayload = thread.messages
        .filter((m) => m.role === 'user' || (m.role === 'assistant' && m.source !== 'system' && m.source !== 'error'))
        .slice(-10)
        .map((m) => ({ role: m.role, content: m.content }));

      const res = await fetch('/api/audit/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          message,
          auditContext: state.activeAudit || {},
          history: historyPayload
        })
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Inference request failed');

      thread.messages.push({
        role: 'assistant',
        content: data.reply || 'Analysis complete.',
        source: data.source || 'rule-based-fallback',
        model: data.model || 'deterministic-rule-engine',
        citations: data.citations || []
      });
      document.getElementById('copilotModeBadge').textContent = data.source === 'gemini' ? 'Gemini Active' : 'Rule-Based Engine';
    } catch (err) {
      thread.messages.push({
        role: 'assistant',
        content: `Inference error: ${err.message}. Verify backend connectivity and try again.`,
        source: 'error',
        model: 'error',
        citations: []
      });
      document.getElementById('copilotModeBadge').textContent = 'Error';
    } finally {
      saveThreads();
      document.getElementById('copilotSendBtn').disabled = false;
      document.getElementById('drawerSendBtn').disabled = false;
      renderCopilotWorkspace();
    }
  }

  // ==================== HISTORY, MONITORING, REPORTS, SETTINGS ====================
  function renderHistoryTable() {
    const tbody = document.getElementById('historyTableBody');
    const query = (document.getElementById('historySearchInput').value || '').toLowerCase();
    const gradeFilter = document.getElementById('historyGradeFilter').value;

    document.getElementById('historyPersistenceBadge').textContent =
      `Source: ${state.persistenceMode === 'mongodb' ? 'MongoDB Atlas' : 'Session Memory'}`;

    const filtered = state.history.filter((a) => {
      if (gradeFilter !== 'all' && a.grade !== gradeFilter) return false;
      if (query && !(a.url || '').toLowerCase().includes(query)) return false;
      return true;
    });

    if (filtered.length === 0) {
      tbody.innerHTML = '<tr><td colspan="8" style="text-align:center;padding:28px;color:var(--text-secondary);">No audit history entries match your filter. Run a Website Audit to record snapshots.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map((a) => {
      const score = a.score ?? a.securityScore;
      const findingsCount = (a.structuredFindings || a.deductions || []).length;
      const isSim = Boolean(a.headers?.isSimulated || a.domAnalysis?.isSimulated);
      const driftBadge = a.trend === 'improved'
        ? `<span class="badge badge-success">+${a.deltaScore}</span>`
        : a.trend === 'declined'
          ? `<span class="badge badge-critical">${a.deltaScore}</span>`
          : '<span class="badge badge-neutral">Baseline</span>';

      return `
        <tr>
          <td class="mono" style="font-weight:500;">${escapeHtml(a.url)}</td>
          <td class="mono" style="font-weight:600;">${score}/100</td>
          <td><span class="badge ${getGradeBadgeClass(a.grade)}">${escapeHtml(a.grade || '--')}</span></td>
          <td><span class="badge badge-neutral">${findingsCount} items</span></td>
          <td>${driftBadge}</td>
          <td><span class="badge ${isSim ? 'badge-warning' : 'badge-success'}">${isSim ? 'Simulated' : 'Live'}</span></td>
          <td style="color:var(--text-secondary);font-size:12px;">${formatTimestamp(a.timestamp)}</td>
          <td>
            <div style="display:flex;gap:6px;">
              <button type="button" class="btn btn-secondary btn-sm" onclick="window.secguardInspect('${escapeHtml(a._id || a.auditId)}')">Inspect</button>
              <button type="button" class="btn btn-ghost btn-sm" onclick="window.secguardRunTarget('${escapeHtml(a.url)}')">Rescan</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');
  }

  function renderReportsView() {
    const el = document.getElementById('reportsSummaryBody');
    const r = state.activeAudit;
    if (!r) {
      el.innerHTML = '<div class="empty-state"><div class="empty-title">No audit selected for export</div><div class="empty-desc">Run a Website Audit or inspect an entry from Audit History first.</div><button type="button" class="btn btn-primary btn-sm" onclick="window.secguardNav(\'website-audit\')">Go to Website Audit</button></div>';
      return;
    }
    el.innerHTML = `
      <div class="config-list">
        <div class="config-row"><span>Target Surface</span><span class="mono" style="font-weight:600;">${escapeHtml(r.url)}</span></div>
        <div class="config-row"><span>Deterministic Score</span><span class="badge ${getGradeBadgeClass(r.grade)}">${r.score ?? r.securityScore}/100 (Grade ${escapeHtml(r.grade)})</span></div>
        <div class="config-row"><span>Audit Timestamp</span><span>${formatTimestamp(r.timestamp)}</span></div>
        <div class="config-row"><span>Structured Findings</span><span>${(r.structuredFindings || []).length} findings</span></div>
        <div class="config-row"><span>AI Analysis Engine</span><span class="badge ${r.aiSource === 'gemini' ? 'badge-primary' : 'badge-neutral'}">${r.aiSource === 'gemini' ? 'Gemini AI' : 'Rule-Based Fallback'}</span></div>
      </div>
    `;
  }

  function renderSettingsDiagnostics() {
    const el = document.getElementById('settingsDiagnosticsList');
    if (!el) return;
    const h = state.health;
    if (!h) {
      el.innerHTML = '<div style="font-size:12.5px;color:var(--text-secondary);">Checking backend endpoints…</div>';
      return;
    }
    el.innerHTML = `
      <div class="config-row"><span>API Server</span><span class="badge badge-success">HTTP 200 OK</span></div>
      <div class="config-row"><span>MongoDB Persistence</span><span class="badge ${h.mongo ? 'badge-success' : 'badge-warning'}">${h.mongo ? 'Connected' : 'Offline (Session Store)'}</span></div>
      <div class="config-row"><span>Redis / BullMQ</span><span class="badge ${h.redis ? 'badge-success' : 'badge-warning'}">${h.redis ? 'Connected' : 'In-Memory Queue'}</span></div>
      <div class="config-row"><span>Gemini API Key</span><span class="badge ${h.geminiConfigured ? 'badge-success' : 'badge-warning'}">${h.geminiConfigured ? 'Configured (' + escapeHtml(h.geminiModel) + ')' : 'Inactive (Rule-Based Fallback)'}</span></div>
    `;
  }

  // ==================== INSPECT & EXPORTS ====================
  async function inspectAuditById(auditId, shouldNavigate = true) {
    if (!auditId) return;
    const localMatch = state.history.find((a) => a._id === auditId || a.auditId === auditId);
    try {
      const res = await fetch(`/api/audit/result/${encodeURIComponent(auditId)}`);
      if (res.ok) {
        const full = await res.json();
        state.activeAudit = full;
        renderAuditReport(full);
        if (shouldNavigate) navigateTo('website-audit');
        return;
      }
    } catch (e) {}

    if (localMatch) {
      state.activeAudit = localMatch;
      renderAuditReport(localMatch);
      if (shouldNavigate) navigateTo('website-audit');
    }
  }

  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    a.click();
    URL.revokeObjectURL(url);
  }

  function exportJsonReport() {
    if (!state.activeAudit) return alert('Run or select an audit first.');
    const clean = state.activeAudit.url.replace(/^https?:\/\//, '').replace(/[^a-z0-9.-]/gi, '_');
    downloadFile(`SecGuard-${clean}.json`, JSON.stringify(state.activeAudit, null, 2), 'application/json');
  }

  function exportMarkdownReport() {
    if (!state.activeAudit) return alert('Run or select an audit first.');
    const r = state.activeAudit;
    const clean = r.url.replace(/^https?:\/\//, '').replace(/[^a-z0-9.-]/gi, '_');
    const md = `# SecGuard AI Security Report\n\n- **Target**: ${r.url}\n- **Score**: ${r.score ?? r.securityScore}/100 (Grade ${r.grade})\n- **Timestamp**: ${r.timestamp}\n\n${r.aiInsights || ''}`;
    downloadFile(`SecGuard-${clean}.md`, md, 'text/markdown');
  }

  async function exportPdfReport() {
    const r = state.activeAudit;
    if (!r) return alert('Run or select an audit before exporting PDF.');
    if (typeof html2pdf === 'undefined') return alert('PDF renderer library still loading.');

    const btn = document.getElementById('exportPdfBtn');
    const prevHtml = btn.innerHTML;
    btn.disabled = true;
    btn.textContent = 'Generating PDF…';

    const container = document.getElementById('pdfPrintContainer');
    const score = r.score ?? r.securityScore ?? 0;
    const h = r.headers || {};
    const dom = r.domAnalysis || {};
    const js = dom.javascriptAnalysis || {};
    document.getElementById('pdfAuditDate').textContent = new Date(r.timestamp || Date.now()).toUTCString();
    document.getElementById('pdfTargetUrl').textContent = r.url;
    document.getElementById('pdfScoreText').textContent = `${score}/100`;
    document.getElementById('pdfGradeBadge').textContent = `GRADE ${r.grade}`;
    document.getElementById('pdfEvidenceSummary').textContent =
      `Headers: ${h.isSimulated ? 'Simulated' : 'Live'} · DOM: ${dom.isSimulated ? 'Simulated' : 'Live'} · JavaScript: ${js.scriptsAnalyzed || 0} sources (${js.status || 'unavailable'}) · AI: ${r.aiSource === 'gemini' ? 'Gemini' : 'Rule-Based'}`;

    const tls = h.tls || r.ssl || {};

    const headersDef = [
      { name: 'Content-Security-Policy', std: 'CSP Level 3', val: h.csp, impact: 'Blocks XSS' },
      { name: 'Strict-Transport-Security', std: 'RFC 6797', val: h.hsts, impact: 'Forces HTTPS' },
      { name: 'X-Frame-Options', std: 'RFC 7034', val: h.xFrame, impact: 'Stops clickjacking' },
      { name: 'X-Content-Type-Options', std: 'FETCH', val: h.xContentTypeOptions, impact: 'Stops MIME sniffing' },
      { name: 'Referrer-Policy', std: 'W3C', val: h.referrerPolicy, impact: 'Limits URL leakage' },
      { name: 'Permissions-Policy', std: 'W3C', val: h.permissionsPolicy, impact: 'Restricts sensors' }
    ];

    document.getElementById('pdfHeadersTableBody').innerHTML = headersDef.map((item, i) => `
      <tr style="background:${i % 2 === 0 ? '#fff' : '#F7F8FC'}">
        <td style="padding:5px;border:1px solid #E2E8F0;">${item.name}</td>
        <td style="padding:5px;border:1px solid #E2E8F0;">${item.std}</td>
        <td style="padding:5px;border:1px solid #E2E8F0;">${item.val ? 'PRESENT' : 'MISSING'}</td>
        <td style="padding:5px;border:1px solid #E2E8F0;">${item.impact}</td>
      </tr>
    `).join('');

    document.getElementById('pdfTlsTableBody').innerHTML = `
      <tr><td style="padding:5px;border:1px solid #E2E8F0;">Protocol</td><td style="padding:5px;border:1px solid #E2E8F0;">${escapeHtml(tls.protocol || 'TLSv1.3')}</td><td style="padding:5px;border:1px solid #E2E8F0;">MODERN</td></tr>
      <tr><td style="padding:5px;border:1px solid #E2E8F0;">Cipher</td><td style="padding:5px;border:1px solid #E2E8F0;">${escapeHtml(tls.cipher || 'TLS_AES_256_GCM_SHA384')}</td><td style="padding:5px;border:1px solid #E2E8F0;">AEAD</td></tr>
      <tr><td style="padding:5px;border:1px solid #E2E8F0;">Authority</td><td style="padding:5px;border:1px solid #E2E8F0;">${escapeHtml(tls.issuer || 'Trusted CA')}</td><td style="padding:5px;border:1px solid #E2E8F0;">${tls.authorized !== false ? 'VALID' : 'UNVERIFIED'}</td></tr>
    `;

    document.getElementById('pdfDomTableBody').innerHTML = `
      <tr><td style="padding:5px;border:1px solid #E2E8F0;">Inline scripts</td><td style="padding:5px;border:1px solid #E2E8F0;">${dom.inlineScriptCount || 0}</td><td style="padding:5px;border:1px solid #E2E8F0;">${(dom.inlineScriptCount || 0) > 3 ? 'MODERATE' : 'LOW'}</td></tr>
      <tr><td style="padding:5px;border:1px solid #E2E8F0;">JavaScript source coverage</td><td style="padding:5px;border:1px solid #E2E8F0;">${js.scriptsAnalyzed || 0} inspected; ${js.scriptsSkipped || 0} skipped; ${js.scriptsFailed || 0} failures; ${js.scriptsTruncated || 0} truncated</td><td style="padding:5px;border:1px solid #E2E8F0;">${escapeHtml(js.status || 'UNAVAILABLE').toUpperCase()}</td></tr>
      <tr><td style="padding:5px;border:1px solid #E2E8F0;">Dynamic evaluation</td><td style="padding:5px;border:1px solid #E2E8F0;">${js.dynamicCodeExecutionCount || 0} patterns</td><td style="padding:5px;border:1px solid #E2E8F0;">${(js.dynamicCodeExecutionCount || 0) > 0 ? 'REVIEW' : 'NONE FOUND'}</td></tr>
      <tr><td style="padding:5px;border:1px solid #E2E8F0;">HTML-writing DOM sinks</td><td style="padding:5px;border:1px solid #E2E8F0;">${js.unsafeDomSinkCount || 0} patterns</td><td style="padding:5px;border:1px solid #E2E8F0;">${(js.unsafeDomSinkCount || 0) > 0 ? 'REVIEW' : 'NONE FOUND'}</td></tr>
      <tr><td style="padding:5px;border:1px solid #E2E8F0;">HTTP URL references</td><td style="padding:5px;border:1px solid #E2E8F0;">${js.insecureHttpReferenceCount || 0} patterns</td><td style="padding:5px;border:1px solid #E2E8F0;">${(js.insecureHttpReferenceCount || 0) > 0 ? 'REVIEW' : 'NONE FOUND'}</td></tr>
      <tr><td style="padding:5px;border:1px solid #E2E8F0;">Legacy jQuery</td><td style="padding:5px;border:1px solid #E2E8F0;">${dom.vulnerableJQueryDetected ? 'Detected' : 'Clean'}</td><td style="padding:5px;border:1px solid #E2E8F0;">${dom.vulnerableJQueryDetected ? 'CRITICAL' : 'CLEAN'}</td></tr>
      <tr><td style="padding:5px;border:1px solid #E2E8F0;">Form actions</td><td style="padding:5px;border:1px solid #E2E8F0;">${dom.formActionHttp ? 'HTTP' : 'HTTPS'}</td><td style="padding:5px;border:1px solid #E2E8F0;">${dom.formActionHttp ? 'HIGH RISK' : 'SECURE'}</td></tr>
    `;

    document.getElementById('pdfAiBody').innerHTML = window.renderMarkdown(r.aiInsights || '', { includeCopy: false });

    container.style.display = 'block';
    state.pdfCharts.forEach((c) => c.destroy());
    state.pdfCharts = [];

    const passedH = headersDef.filter((x) => x.val).length;
    const domChecks = [
      !dom.vulnerableJQueryDetected,
      !dom.formActionHttp,
      !dom.possibleExposedSecret,
      (dom.inlineScriptCount || 0) <= 3,
      !(js.dynamicCodeExecutionCount || 0),
      !(js.unsafeDomSinkCount || 0),
      !(js.insecureHttpReferenceCount || 0),
      js.status === 'complete'
    ];
    const domClean = domChecks.filter(Boolean).length;
    const findings = r.structuredFindings || [];

    state.pdfCharts.push(new Chart(document.getElementById('pdfScoreChart'), {
      type: 'doughnut',
      data: { labels: ['Secured', 'Deduction'], datasets: [{ data: [score, Math.max(0, 100 - score)], backgroundColor: ['#B9FF66', '#191A23'], borderWidth: 0 }] },
      options: { responsive: false, animation: false, plugins: { legend: { display: false } }, cutout: '70%' }
    }));
    state.pdfCharts.push(new Chart(document.getElementById('pdfVectorChart'), {
      type: 'pie',
      data: { labels: ['H Pass', 'H Miss', 'DOM Pass', 'DOM Issue'], datasets: [{ data: [passedH, 6 - passedH, domClean, domChecks.length - domClean], backgroundColor: ['#B9FF66', '#EF4444', '#191A23', '#F59E0B'], borderWidth: 1, borderColor: '#fff' }] },
      options: { responsive: false, animation: false, plugins: { legend: { display: false } } }
    }));
    state.pdfCharts.push(new Chart(document.getElementById('pdfSeverityChart'), {
      type: 'bar',
      data: {
        labels: ['Crit', 'High', 'Med', 'Low'],
        datasets: [{
          data: [
            findings.filter((f) => f.severity === 'critical').length,
            findings.filter((f) => f.severity === 'high').length,
            findings.filter((f) => f.severity === 'medium').length,
            findings.filter((f) => f.severity === 'low').length
          ],
          backgroundColor: ['#EF4444', '#F59E0B', '#38BDF8', '#B9FF66']
        }]
      },
      options: { responsive: false, animation: false, plugins: { legend: { display: false } }, scales: { y: { beginAtZero: true, ticks: { stepSize: 1 } } } }
    }));

    await new Promise((res) => setTimeout(res, 220));
    const cleanTarget = r.url.replace(/^https?:\/\//, '').replace(/[^a-z0-9.-]/gi, '_').slice(0, 32);
    try {
      await html2pdf().set({
        margin: [8, 8, 8, 8],
        filename: `SecGuard-Audit-${cleanTarget}.pdf`,
        image: { type: 'jpeg', quality: 0.98 },
        html2canvas: { scale: 2, useCORS: true, logging: false, scrollY: 0 },
        jsPDF: { unit: 'mm', format: 'a4', orientation: 'portrait' }
      }).from(container).save();
      addNotification('PDF Exported', `Saved SecGuard-Audit-${cleanTarget}.pdf`);
    } catch (err) {
      alert('PDF export notice: ' + err.message);
    } finally {
      container.style.display = 'none';
      btn.disabled = false;
      btn.innerHTML = prevHtml;
    }
  }

  // ==================== COMMAND PALETTE ====================
  function openCommandPalette() {
    document.getElementById('cmdModalBackdrop').classList.add('open');
    const inp = document.getElementById('cmdInput');
    inp.value = '';
    renderCommandItems('');
    setTimeout(() => inp.focus(), 20);
  }

  function closeCommandPalette() {
    document.getElementById('cmdModalBackdrop').classList.remove('open');
  }

  function renderCommandItems(query) {
    const q = (query || '').trim().toLowerCase();
    const commands = [
      { label: 'Go to Overview Dashboard', hint: 'Workspace', action: () => navigateTo('overview') },
      { label: 'Go to Website Audit', hint: 'Scanner', action: () => navigateTo('website-audit') },
      { label: 'Go to Vulnerabilities Explorer', hint: 'Findings', action: () => navigateTo('vulnerabilities') },
      { label: 'Go to AI Security Copilot', hint: 'Assistant', action: () => navigateTo('copilot') },
      { label: 'Go to Audit History', hint: 'Drift Log', action: () => navigateTo('history') },
      { label: 'Go to Reports & Exports', hint: 'PDF / JSON', action: () => navigateTo('reports') },
      { label: 'Go to Settings & Diagnostics', hint: 'Config', action: () => navigateTo('settings') },
      { label: 'Toggle Light / Dark Theme', hint: 'Appearance', action: () => applyTheme(state.theme === 'dark' ? 'light' : 'dark') },
      { label: 'Audit github.com', hint: 'Preset Scan', action: () => { navigateTo('website-audit'); document.getElementById('targetInput').value = 'https://github.com'; dispatchAudit(); } },
      { label: 'Audit cloudflare.com', hint: 'Preset Scan', action: () => { navigateTo('website-audit'); document.getElementById('targetInput').value = 'https://cloudflare.com'; dispatchAudit(); } }
    ];

    if (q && q.includes('.') && !q.includes(' ')) {
      commands.unshift({
        label: `Run Website Audit for "${query.trim()}"`,
        hint: 'Live Scan',
        action: () => {
          navigateTo('website-audit');
          document.getElementById('targetInput').value = query.trim();
          validateTargetUrl(query.trim());
          dispatchAudit();
        }
      });
    }

    const filtered = commands.filter((c) => !q || c.label.toLowerCase().includes(q) || c.hint.toLowerCase().includes(q));
    const listEl = document.getElementById('cmdList');
    listEl.innerHTML = filtered.map((c, idx) => `
      <div class="cmd-item" data-cmd-idx="${idx}">
        <span>${escapeHtml(c.label)}</span>
        <span class="badge badge-neutral">${escapeHtml(c.hint)}</span>
      </div>
    `).join('');

    listEl.querySelectorAll('.cmd-item').forEach((el) => {
      el.addEventListener('click', () => {
        const idx = Number(el.dataset.cmdIdx);
        closeCommandPalette();
        filtered[idx].action();
      });
    });
  }

  // ==================== GLOBAL BRIDGES & BOOTSTRAP ====================
  window.secguardNav = navigateTo;
  window.secguardInspect = (id) => inspectAuditById(id, true);
  window.secguardRunTarget = (url) => {
    navigateTo('website-audit');
    document.getElementById('targetInput').value = url;
    validateTargetUrl(url);
    dispatchAudit();
  };
  window.secguardAskAboutFinding = (title, targetUrl) => {
    navigateTo('copilot');
    sendCopilotMessage(`How do I remediate "${title}" on ${targetUrl || 'my web surface'}? Provide production server configuration snippets.`);
  };

  function bindEvents() {
    document.querySelectorAll('[data-route]').forEach((el) => {
      el.addEventListener('click', (e) => {
        e.preventDefault();
        navigateTo(el.dataset.route);
      });
    });

    document.querySelectorAll('[data-goto]').forEach((el) => {
      el.addEventListener('click', () => navigateTo(el.dataset.goto));
    });

    document.getElementById('themeToggleBtn').addEventListener('click', () => {
      applyTheme(state.theme === 'dark' ? 'light' : 'dark');
    });

    document.getElementById('drawerToggleBtn').addEventListener('click', () => {
      document.getElementById('copilotDrawer').classList.toggle('open');
      renderCopilotMessagesInto(document.getElementById('drawerMessages'));
    });

    document.getElementById('closeDrawerBtn').addEventListener('click', () => {
      document.getElementById('copilotDrawer').classList.remove('open');
    });

    document.getElementById('cmdPaletteBtn').addEventListener('click', openCommandPalette);
    document.getElementById('cmdModalBackdrop').addEventListener('click', (e) => {
      if (e.target.id === 'cmdModalBackdrop') closeCommandPalette();
    });
    document.getElementById('cmdInput').addEventListener('input', (e) => renderCommandItems(e.target.value));
    document.addEventListener('keydown', (e) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        openCommandPalette();
      } else if (e.key === 'Escape') {
        closeCommandPalette();
      }
    });

    // Website Audit inputs
    const targetInput = document.getElementById('targetInput');
    targetInput.addEventListener('input', (e) => validateTargetUrl(e.target.value));
    targetInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        dispatchAudit();
      }
    });
    document.getElementById('dispatchBtn').addEventListener('click', dispatchAudit);
    document.getElementById('repositoryScanForm').addEventListener('submit', (event) => {
      event.preventDefault();
      runRepositoryAudit();
    });
    document.querySelectorAll('.preset-chip').forEach((btn) => {
      btn.addEventListener('click', () => {
        targetInput.value = btn.dataset.url;
        validateTargetUrl(btn.dataset.url);
        dispatchAudit();
      });
    });

    const scanModeSelect = document.getElementById('scanModeSelect');
    const settingsScanMode = document.getElementById('settingsScanModeSelect');
    scanModeSelect.value = state.scanMode;
    settingsScanMode.value = state.scanMode;

    const syncMode = (val) => {
      state.scanMode = val;
      localStorage.setItem(STORAGE.SCAN_MODE, val);
      scanModeSelect.value = val;
      settingsScanMode.value = val;
    };
    scanModeSelect.addEventListener('change', (e) => syncMode(e.target.value));
    settingsScanMode.addEventListener('change', (e) => syncMode(e.target.value));

    // Report Tabs
    document.querySelectorAll('[data-report-tab]').forEach((btn) => {
      btn.addEventListener('click', () => {
        document.querySelectorAll('[data-report-tab]').forEach((b) => b.classList.remove('active'));
        document.querySelectorAll('.tab-pane').forEach((p) => p.classList.remove('active'));
        btn.classList.add('active');
        document.getElementById(btn.dataset.reportTab).classList.add('active');
      });
    });

    document.getElementById('askCopilotFromReportBtn').addEventListener('click', () => {
      document.getElementById('copilotDrawer').classList.add('open');
      renderCopilotMessagesInto(document.getElementById('drawerMessages'));
    });

    document.getElementById('exportPdfBtn').addEventListener('click', exportPdfReport);
    document.getElementById('exportJsonFromReportBtn').addEventListener('click', exportJsonReport);
    document.getElementById('reportsExportPdfBtn').addEventListener('click', exportPdfReport);
    document.getElementById('reportsExportJsonBtn').addEventListener('click', exportJsonReport);
    document.getElementById('reportsExportMdBtn').addEventListener('click', exportMarkdownReport);

    document.getElementById('copyRawEvidenceBtn').addEventListener('click', () => {
      const txt = document.getElementById('rawTelemetryJson').textContent;
      navigator.clipboard.writeText(txt).then(() => addNotification('Copied Evidence', 'Raw telemetry JSON copied to clipboard'));
    });

    // Vulnerabilities filters
    document.getElementById('vulnSearchInput').addEventListener('input', renderVulnerabilitiesExplorer);
    document.getElementById('vulnSeverityFilter').addEventListener('change', renderVulnerabilitiesExplorer);
    document.getElementById('vulnValidationFilter').addEventListener('change', renderVulnerabilitiesExplorer);
    document.getElementById('vulnAskCopilotBtn').addEventListener('click', () => navigateTo('copilot'));

    // Copilot Full & Drawer
    document.getElementById('newConversationBtn').addEventListener('click', () => {
      const t = createNewThreadObject('Security Consultation');
      state.threads.unshift(t);
      state.activeThreadId = t.id;
      saveThreads();
      renderCopilotWorkspace();
    });

    document.getElementById('copilotSendBtn').addEventListener('click', () => {
      const inp = document.getElementById('copilotInput');
      const val = inp.value;
      inp.value = '';
      sendCopilotMessage(val);
    });
    document.getElementById('copilotInput').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        const val = e.target.value;
        e.target.value = '';
        sendCopilotMessage(val);
      }
    });

    document.getElementById('drawerSendBtn').addEventListener('click', () => {
      const inp = document.getElementById('drawerInput');
      const val = inp.value;
      inp.value = '';
      sendCopilotMessage(val);
    });
    document.getElementById('drawerInput').addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        const val = e.target.value;
        e.target.value = '';
        sendCopilotMessage(val);
      }
    });

    document.querySelectorAll('.copilot-suggest, .drawer-suggest').forEach((btn) => {
      btn.addEventListener('click', () => sendCopilotMessage(btn.dataset.prompt));
    });

    // History & Refresh
    document.getElementById('historySearchInput').addEventListener('input', renderHistoryTable);
    document.getElementById('historyGradeFilter').addEventListener('change', renderHistoryTable);
    document.getElementById('historyRefreshBtn').addEventListener('click', loadAuditHistory);
    document.getElementById('overviewRefreshBtn').addEventListener('click', () => {
      loadSystemHealth();
      loadAuditHistory();
    });
    document.getElementById('refreshHealthBtn').addEventListener('click', loadSystemHealth);
    document.getElementById('settingsHealthRefreshBtn').addEventListener('click', loadSystemHealth);
    document.getElementById('clearNotifBtn').addEventListener('click', () => {
      state.notifications = [];
      renderNotifications();
    });
    document.getElementById('settingsThemeSelect').addEventListener('change', (e) => applyTheme(e.target.value));
    document.getElementById('clearLocalCacheBtn').addEventListener('click', () => {
      localStorage.removeItem(STORAGE.RECENT_TARGETS);
      localStorage.removeItem(STORAGE.COPILOT_THREADS);
      state.threads = [createNewThreadObject('Initial Consultation')];
      state.activeThreadId = state.threads[0].id;
      renderRecentTargetChips();
      renderCopilotWorkspace();
      addNotification('Cache Cleared', 'Browser-cached targets and Copilot conversations cleared.');
    });
  }

  function init() {
    hydrateIcons();
    applyTheme(state.theme);
    initSidebarAndPopovers();
    bindEvents();
    renderRecentTargetChips();
    renderNotifications();
    renderCopilotWorkspace();
    validateTargetUrl(document.getElementById('targetInput').value);

    const initialHash = location.hash.replace('#', '');
    navigateTo(initialHash || 'overview');

    loadSystemHealth();
    loadUserSession();
    loadAuditHistory();
  }

  document.addEventListener('DOMContentLoaded', init);
})();

