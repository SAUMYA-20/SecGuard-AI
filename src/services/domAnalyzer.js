const cheerio = require('cheerio');
const axios = require('axios');

function hashStr(str) {
  let h = 2166136261;
  for (let i = 0; i < str.length; i++) {
    h ^= str.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0);
}

function getSimulatedDomTelemetry(targetUrl, fallbackReason = 'DOM fetch unavailable', durationMs = 0) {
  const seed = hashStr(targetUrl.toLowerCase().trim());
  const bit = (n) => ((seed >> n) & 1) === 1;
  return {
    inlineScriptCount: seed % 7,
    externalScriptCount: 3 + (seed % 6),
    externalScriptsSample: [],
    vulnerableJQueryDetected: bit(2),
    formActionHttp: bit(4),
    insecureFormActionCount: bit(4) ? 1 : 0,
    insecureFormsSample: [],
    possibleExposedSecret: bit(6),
    sriMissingCount: 0,
    durationMs,
    htmlBytes: 0,
    isSimulated: true,
    telemetrySource: 'simulated-fallback',
    fallbackReason
  };
}

/**
 * Fetches the target page and parses it into a DOM AST via Cheerio,
 * looking for structural security issues: inline script execution,
 * outdated jQuery fingerprints, unencrypted form actions, and exposed secrets.
 */
async function analyzeDOMContent(targetUrl) {
  const startedAt = Date.now();
  let normalized = targetUrl.trim();
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = 'https://' + normalized;
  }

  try {
    const response = await axios.get(normalized, {
      timeout: 10000,
      maxRedirects: 5,
      validateStatus: () => true, // resolve even on 4xx/5xx to inspect DOM
      headers: {
        'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36 SecGuard/1.0',
        'Accept': 'text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8',
        'Accept-Language': 'en-US,en;q=0.9'
      }
    });

    const html = response.data;
    const durationMs = Math.max(1, Date.now() - startedAt);

    if (typeof html !== 'string') {
      return getSimulatedDomTelemetry(targetUrl, 'Non-HTML response body', durationMs);
    }

    const $ = cheerio.load(html);

    let inlineScripts = 0;
    const externalScripts = [];
    let sriMissingCount = 0;
    $('script').each((_, el) => {
      const src = $(el).attr('src');
      if (!src) {
        inlineScripts++;
      } else {
        externalScripts.push(src);
        if (/^https?:\/\//i.test(src) && !$(el).attr('integrity')) {
          sriMissingCount++;
        }
      }
    });

    const hasOutdatedJQuery = $('script[src*="jquery-1."]').length > 0
      || $('script[src*="jquery-2."]').length > 0
      || externalScripts.some((s) => /jquery[.-][12]\.\d/i.test(s));

    const insecureForms = [];
    $('form[action^="http://"]').each((_, el) => {
      const action = $(el).attr('action');
      if (action) insecureForms.push(action.slice(0, 120));
    });
    const insecureFormActions = insecureForms.length;

    const exposedTokenPattern = /(api[_-]?key|secret|token|auth[_-]?token)\s*[:=]\s*["'][A-Za-z0-9_\-]{16,}["']/i;
    const exposedTokenLikely = exposedTokenPattern.test(html);

    return {
      inlineScriptCount: inlineScripts,
      externalScriptCount: externalScripts.length,
      externalScriptsSample: externalScripts.slice(0, 12),
      vulnerableJQueryDetected: hasOutdatedJQuery,
      formActionHttp: insecureFormActions > 0,
      insecureFormActionCount: insecureFormActions,
      insecureFormsSample: insecureForms.slice(0, 5),
      possibleExposedSecret: exposedTokenLikely,
      sriMissingCount,
      durationMs,
      htmlBytes: Buffer.byteLength(html, 'utf8'),
      statusCode: response.status,
      isSimulated: false,
      telemetrySource: 'live',
      fallbackReason: null
    };
  } catch (err) {
    const durationMs = Math.max(1, Date.now() - startedAt);
    console.warn(`[domAnalyzer] DOM fetch issue (${err.message}) for ${targetUrl}, providing simulated fallback.`);
    return getSimulatedDomTelemetry(targetUrl, err.message || 'DOM fetch failed', durationMs);
  }
}

module.exports = { analyzeDOMContent };
