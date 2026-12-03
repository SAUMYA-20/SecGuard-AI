const express = require('express');
const rateLimit = require('express-rate-limit');
const { scanGitHubRepository } = require('../services/repositoryAudit');

const router = express.Router();
const repositoryScanRateLimit = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 3,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Anonymous scan limit reached. Try again in 15 minutes.' }
});
const MAX_ACTIVE_SCANS = 2;
let activeScans = 0;

router.post('/repository-audit', repositoryScanRateLimit, async (req, res) => {
  if (activeScans >= MAX_ACTIVE_SCANS) {
    return res.status(503).json({ error: 'The scanner is busy. Please try again shortly.' });
  }

  activeScans += 1;
  try {
    const result = await scanGitHubRepository(req.body && req.body.repositoryUrl);
    return res.json({ result });
  } catch (error) {
    const clientErrors = {
      INVALID_REPO_URL: 400,
      GIT_NOT_AVAILABLE: 503,
      GITHUB_CLONE_TIMEOUT: 504,
      GITHUB_CLONE_FAILED: 502
    };
    const status = clientErrors[error.code];

    if (status) {
      return res.status(status).json({ error: error.message });
    }

    console.error('[routes/repositoryAudit] Local repository scan failed:', error.message);
    return res.status(500).json({ error: 'Repository scan failed unexpectedly.' });
  } finally {
    activeScans -= 1;
  }
});

module.exports = router;
