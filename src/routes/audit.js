const express = require('express');
const mongoose = require('mongoose');
const { dispatchAuditJob, getJobStatus } = require('../queue/auditQueue');
const { executeAuditScan, getSessionAudits, getSessionAuditById } = require('../services/auditRunner');
const { normalizeAuditUrl } = require('../services/auditUrl');
const { tierRateLimiter, getOrCreateUser } = require('../middleware/rateLimiter');
const { AuditResult } = require('../models/schema');
const { buildStructuredFindings } = require('../services/scoringEngine');
const { chatWithSecurityAgent } = require('../services/aiAgent');

const router = express.Router();

function normalizeUrl(rawUrl) {
  let url = (rawUrl || '').trim();
  if (!url) return '';
  if (!/^https?:\/\//i.test(url)) {
    url = 'https://' + url;
  }
  return url;
}

function buildTimeline(history) {
  return history.map((entry, index) => {
    const olderEntry = history[index + 1];
    const score = typeof entry.securityScore === 'number' ? entry.securityScore : entry.score;
    const olderScore = olderEntry
      ? (typeof olderEntry.securityScore === 'number' ? olderEntry.securityScore : olderEntry.score)
      : null;
    const deltaScore = olderScore !== null
      ? Number((score - olderScore).toFixed(2))
      : 0;

    const structuredFindings = Array.isArray(entry.structuredFindings) && entry.structuredFindings.length > 0
      ? entry.structuredFindings
      : (entry.headers || entry.domAnalysis ? buildStructuredFindings(entry.headers || {}, entry.domAnalysis || {}) : []);

    return {
      ...entry,
      securityScore: score,
      score,
      structuredFindings,
      deltaScore,
      trend: olderEntry
        ? (deltaScore > 0 ? 'improved' : deltaScore < 0 ? 'declined' : 'stable')
        : 'baseline'
    };
  });
}

// POST /api/audit — enqueue or dispatch a new asynchronous security scan
router.post('/audit', tierRateLimiter, async (req, res) => {
  const { url: rawUrl, userId, sync } = req.body;
  if (!rawUrl) {
    return res.status(400).json({ error: 'Target URL is required.' });
  }

  const url = normalizeUrl(rawUrl);

  try {
    new URL(url);
  } catch (err) {
    return res.status(400).json({ error: 'Target must be a valid URL (e.g. github.com or https://example.com)' });
  }

  const effectiveUserId = req.user ? req.user._id : userId;

  if (sync === true) {
    try {
      const result = await executeAuditScan(url, effectiveUserId);
      return res.json({
        message: 'Audit scan completed directly',
        state: 'completed',
        returnvalue: result,
        url,
        tier: 'developer'
      });
    } catch (directErr) {
      return res.status(500).json({ error: 'Direct audit scan failed', detail: directErr.message });
    }
  }

  try {
    const jobId = await dispatchAuditJob(url, effectiveUserId);
    res.status(202).json({
      message: 'Audit job dispatched successfully',
      jobId,
      url,
      tier: 'developer'
    });
  } catch (err) {
    console.error('[routes/audit] Dispatch failed:', err.message);
    res.status(500).json({ error: 'Failed to dispatch audit job', detail: err.message });
  }
});

// POST /api/audit/direct — direct synchronous execution
router.post('/audit/direct', tierRateLimiter, async (req, res) => {
  const { url: rawUrl, userId } = req.body;
  if (!rawUrl) return res.status(400).json({ error: 'Target URL is required.' });
  const url = normalizeUrl(rawUrl);
  try {
    const effectiveUserId = req.user ? req.user._id : userId;
    const result = await executeAuditScan(url, effectiveUserId);
    res.json({ success: true, returnvalue: result });
  } catch (err) {
    res.status(500).json({ error: 'Scan error', detail: err.message });
  }
});

// GET /api/audit/result/:auditId — fetch full persisted or session-memory audit document
router.get('/audit/result/:auditId', async (req, res) => {
  try {
    const sessionItem = getSessionAuditById(req.params.auditId);
    if (mongoose.connection.readyState !== 1) {
      if (sessionItem) return res.json(sessionItem);
      return res.status(404).json({ error: 'Audit result not found in session store (MongoDB offline)' });
    }
    if (!mongoose.Types.ObjectId.isValid(req.params.auditId)) {
      if (sessionItem) return res.json(sessionItem);
      return res.status(404).json({ error: 'Audit result not found' });
    }
    const result = await AuditResult.findById(req.params.auditId).lean();
    if (!result) {
      if (sessionItem) return res.json(sessionItem);
      return res.status(404).json({ error: 'Audit result not found' });
    }
    const structuredFindings = Array.isArray(result.structuredFindings) && result.structuredFindings.length > 0
      ? result.structuredFindings
      : buildStructuredFindings(result.headers || {}, result.domAnalysis || {});
    res.json({
      ...result,
      auditId: result._id.toString(),
      score: result.securityScore,
      structuredFindings
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to retrieve audit result', detail: err.message });
  }
});

// GET /api/audit/history — historical drift timeline (MongoDB or session fallback)
router.get('/audit/history/:userId?', async (req, res) => {
  try {
    const requestedUserId = req.params.userId || req.query.userId;
    const { url } = req.query;
    const filter = {};

    if (requestedUserId && !mongoose.Types.ObjectId.isValid(requestedUserId)) {
      return res.status(400).json({ error: 'Invalid userId format' });
    }

    let historyUrl = null;
    if (url) {
      try {
        historyUrl = normalizeAuditUrl(url);
      } catch (err) {
        return res.status(400).json({ error: 'Target must be a valid URL' });
      }
    }

    if (mongoose.connection.readyState !== 1) {
      const sessionHistory = getSessionAudits(historyUrl);
      res.set('X-Persistence-Mode', 'session-memory');
      return res.json(buildTimeline(sessionHistory));
    }

    const user = requestedUserId
      ? { _id: requestedUserId }
      : await getOrCreateUser(undefined, 'developer');
    filter.userId = user._id;

    if (historyUrl) {
      const legacyUrl = normalizeUrl(url);
      filter.$or = [
        { normalizedUrl: historyUrl },
        { url: legacyUrl },
        { url: historyUrl }
      ];
    }

    const history = await AuditResult.find(filter)
      .sort({ timestamp: -1, _id: -1 })
      .limit(30)
      .select('url normalizedUrl securityScore grade deductions structuredFindings telemetryMeta headers domAnalysis aiSource aiModel timestamp status')
      .lean();

    res.set('X-Persistence-Mode', 'mongodb');
    res.json(buildTimeline(history));
  } catch (err) {
    console.error('[routes/audit] History lookup failed:', err.message);
    res.status(500).json({ error: 'Failed to retrieve audit history', detail: err.message });
  }
});

// GET /api/audit/:jobId — poll BullMQ / in-memory job status
router.get('/audit/:jobId', async (req, res) => {
  const { jobId } = req.params;
  try {
    const status = await getJobStatus(jobId);
    if (!status) {
      return res.status(404).json({ error: 'Job not found', jobId });
    }
    res.json(status);
  } catch (err) {
    res.status(500).json({ error: 'Failed to get job status', detail: err.message });
  }
});

// POST /api/audit/chat — interactive AI Security Copilot conversation
router.post('/audit/chat', async (req, res) => {
  try {
    const { message, auditContext, history } = req.body;
    if (!message || !message.trim()) {
      return res.status(400).json({ error: 'Message content is required.' });
    }

    const result = await chatWithSecurityAgent({
      userMessage: message,
      auditContext: auditContext || {},
      conversationHistory: history || []
    });

    res.json(result);
  } catch (err) {
    console.error('[routes/audit] AI Copilot chat error:', err.message);
    res.status(500).json({ error: 'AI Copilot inference failed', detail: err.message });
  }
});

// GET /api/user/session — retrieve or create current developer session
router.get('/user/session', async (req, res) => {
  try {
    const user = await getOrCreateUser(req.query.userId, 'developer');
    res.json({
      userId: user._id,
      email: user.email,
      tier: 'Developer Pro',
      unlimited: true,
      authRequired: false,
      scansToday: user.scansToday || 0
    });
  } catch (err) {
    res.status(500).json({ error: 'Failed to get user session', detail: err.message });
  }
});

module.exports = router;
