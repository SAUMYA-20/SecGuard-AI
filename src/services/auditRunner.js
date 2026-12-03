const mongoose = require('mongoose');
const { URL } = require('url');
const { analyzeDOMContent } = require('./domAnalyzer');
const { analyzeHeadersAndTLS } = require('./headerAnalyzer');
const { generateAIEngineeredInsightsWithMeta } = require('./aiAgent');
const { calculateDeterministicScore, gradeFromScore, buildStructuredFindings } = require('./scoringEngine');
const { normalizeAuditUrl } = require('./auditUrl');
const { AuditResult } = require('../models/schema');

// In-memory ring buffer so history & dashboard metrics remain functional even when MongoDB is offline
const sessionAuditStore = [];
const MAX_SESSION_AUDITS = 50;

function recordSessionAudit(record) {
  sessionAuditStore.unshift(record);
  if (sessionAuditStore.length > MAX_SESSION_AUDITS) {
    sessionAuditStore.length = MAX_SESSION_AUDITS;
  }
}

function getSessionAudits(normalizedUrlFilter = null) {
  if (!normalizedUrlFilter) return sessionAuditStore.slice();
  return sessionAuditStore.filter(
    (item) => item.normalizedUrl === normalizedUrlFilter || item.url === normalizedUrlFilter
  );
}

function getSessionAuditById(auditId) {
  return sessionAuditStore.find((item) => item._id === auditId || item.auditId === auditId) || null;
}

async function ensureDBConnection() {
  if (mongoose.connection.readyState === 1) return true;
  if (!process.env.MONGODB_URI) return false;
  try {
    await mongoose.connect(process.env.MONGODB_URI);
    return true;
  } catch (err) {
    console.warn('[auditRunner] MongoDB connection warning:', err.message);
    return false;
  }
}

const STAGE_DEFS = [
  { key: 'validation', label: 'Target Validation' },
  { key: 'tls', label: 'Network and TLS Analysis' },
  { key: 'headers', label: 'HTTP Header Inspection' },
  { key: 'dom', label: 'DOM and Script Analysis' },
  { key: 'scoring', label: 'Deterministic Scoring' },
  { key: 'ai', label: 'AI Security Analysis' }
];

function createInitialStages() {
  return STAGE_DEFS.map((s) => ({
    key: s.key,
    label: s.label,
    status: 'pending',
    durationMs: null,
    detail: null
  }));
}

/**
 * Executes a full multi-vector security scan across 6 tracked stages:
 * 1. Target Validation
 * 2. Network and TLS Analysis
 * 3. HTTP Header Inspection
 * 4. DOM and Script Analysis
 * 5. Deterministic Scoring
 * 6. AI Security Analysis
 */
async function executeAuditScan(url, userId = null, onProgress = null) {
  const stages = createInitialStages();
  const emitProgress = (currentStageIndex) => {
    if (typeof onProgress === 'function') {
      try {
        onProgress({
          currentStageIndex,
          stages: stages.map((s) => ({ ...s }))
        });
      } catch (e) {
        // ignore progress callback errors
      }
    }
  };

  // Stage 1: Target Validation
  const t1 = Date.now();
  stages[0].status = 'active';
  emitProgress(0);

  let normalizedUrl = (url || '').trim();
  if (!/^https?:\/\//i.test(normalizedUrl)) {
    normalizedUrl = 'https://' + normalizedUrl;
  }

  let parsedUrl;
  try {
    parsedUrl = new URL(normalizedUrl);
  } catch (err) {
    stages[0].status = 'failed';
    stages[0].durationMs = Math.max(1, Date.now() - t1);
    stages[0].detail = 'Invalid URL syntax';
    emitProgress(0);
    throw new Error('Target must be a valid URL');
  }

  const historyUrl = normalizeAuditUrl(normalizedUrl);
  stages[0].status = 'completed';
  stages[0].durationMs = Math.max(1, Date.now() - t1);
  stages[0].detail = `${parsedUrl.protocol.replace(':', '').toUpperCase()} · ${parsedUrl.hostname}`;
  emitProgress(0);

  console.log(`[auditRunner] Starting security audit for: ${normalizedUrl}`);

  // Stage 2: Network and TLS Analysis
  const t2 = Date.now();
  stages[1].status = 'active';
  emitProgress(1);

  const headerResult = await analyzeHeadersAndTLS(normalizedUrl);
  if (headerResult.error) {
    stages[1].status = 'failed';
    stages[1].durationMs = Math.max(1, Date.now() - t2);
    stages[1].detail = headerResult.error;
    emitProgress(1);
    throw new Error(headerResult.error);
  }

  stages[1].status = headerResult.isSimulated ? 'warning' : 'completed';
  stages[1].durationMs = headerResult.responseTimeMs || Math.max(1, Date.now() - t2);
  stages[1].detail = headerResult.isSimulated
    ? `Simulated fallback (${headerResult.fallbackReason || 'unreachable'})`
    : `${headerResult.tls ? (headerResult.tls.protocol || 'HTTPS') : 'HTTP'} · ${headerResult.statusCode}`;
  emitProgress(1);

  // Stage 3: HTTP Header Inspection
  const t3 = Date.now();
  stages[2].status = 'active';
  emitProgress(2);

  const headerKeys = ['csp', 'hsts', 'xFrame', 'xContentTypeOptions', 'referrerPolicy', 'permissionsPolicy'];
  const presentHeaders = headerKeys.filter((k) => Boolean(headerResult[k])).length;
  stages[2].status = headerResult.isSimulated ? 'warning' : 'completed';
  stages[2].durationMs = Math.max(1, Date.now() - t3);
  stages[2].detail = `${presentHeaders}/6 security headers present`;
  emitProgress(2);

  // Stage 4: DOM and Script Analysis
  const t4 = Date.now();
  stages[3].status = 'active';
  emitProgress(3);

  const domAnalysis = await analyzeDOMContent(headerResult.finalUrl || normalizedUrl);
  const javascriptAnalysis = domAnalysis.javascriptAnalysis || {};
  stages[3].status = domAnalysis.isSimulated || javascriptAnalysis.status !== 'complete'
    ? 'warning'
    : 'completed';
  stages[3].durationMs = domAnalysis.durationMs || Math.max(1, Date.now() - t4);
  stages[3].detail = domAnalysis.isSimulated
    ? `Simulated fallback (${domAnalysis.fallbackReason || 'fetch failed'})`
    : `${javascriptAnalysis.scriptsAnalyzed || 0} JavaScript sources inspected · ${javascriptAnalysis.status || 'unavailable'}`;
  emitProgress(3);

  // Stage 5: Deterministic Scoring
  const t5 = Date.now();
  stages[4].status = 'active';
  emitProgress(4);

  const { score, deductions } = calculateDeterministicScore(headerResult, domAnalysis);
  const grade = gradeFromScore(score);
  const structuredFindings = buildStructuredFindings(headerResult, domAnalysis);
  stages[4].status = 'completed';
  stages[4].durationMs = Math.max(1, Date.now() - t5);
  stages[4].detail = `${score}/100 (Grade ${grade}) · ${deductions.length} deductions`;
  emitProgress(4);

  // Stage 6: AI Security Analysis
  const t6 = Date.now();
  stages[5].status = 'active';
  emitProgress(5);

  const aiMeta = await generateAIEngineeredInsightsWithMeta({
    url: normalizedUrl,
    score,
    headers: headerResult,
    domAnalysis
  });

  stages[5].status = 'completed';
  stages[5].durationMs = aiMeta.durationMs || Math.max(1, Date.now() - t6);
  stages[5].detail = aiMeta.source === 'gemini'
    ? `Gemini (${aiMeta.model})`
    : 'Rule-based deterministic engine';
  emitProgress(5);

  const timestamp = new Date();
  let auditId = 'audit_' + Date.now() + '_' + Math.random().toString(36).slice(2, 6);
  const dbConnected = await ensureDBConnection();

  const telemetryMeta = {
    headersSource: headerResult.isSimulated ? 'simulated' : 'live',
    domSource: domAnalysis.isSimulated ? 'simulated' : 'live',
    aiSource: aiMeta.source,
    aiModel: aiMeta.model,
    persistence: dbConnected ? 'mongodb' : 'session-memory'
  };

  if (dbConnected) {
    try {
      const validUserId = (userId && mongoose.Types.ObjectId.isValid(userId)) ? userId : null;
      const result = await AuditResult.create({
        userId: validUserId,
        url: normalizedUrl,
        normalizedUrl: historyUrl,
        timestamp,
        securityScore: score,
        grade,
        aiInsights: aiMeta.text,
        aiSource: aiMeta.source,
        aiModel: aiMeta.model,
        deductions,
        structuredFindings,
        stages,
        telemetryMeta,
        headers: headerResult,
        ssl: headerResult.tls,
        domAnalysis,
        status: 'complete'
      });
      auditId = result._id.toString();
      console.log(`[auditRunner] Scan persisted to MongoDB (${auditId}) for ${normalizedUrl}`);
    } catch (err) {
      console.warn('[auditRunner] Failed to persist scan to DB:', err.message);
      telemetryMeta.persistence = 'session-memory';
    }
  }

  const finalPayload = {
    success: true,
    auditId,
    _id: auditId,
    url: normalizedUrl,
    normalizedUrl: historyUrl,
    score,
    securityScore: score,
    grade,
    deductions,
    structuredFindings,
    stages,
    telemetryMeta,
    aiInsights: aiMeta.text,
    aiSource: aiMeta.source,
    aiModel: aiMeta.model,
    headers: headerResult,
    ssl: headerResult.tls,
    domAnalysis,
    status: 'complete',
    timestamp: timestamp.toISOString()
  };

  recordSessionAudit(finalPayload);
  return finalPayload;
}

module.exports = {
  executeAuditScan,
  ensureDBConnection,
  getSessionAudits,
  getSessionAuditById
};
