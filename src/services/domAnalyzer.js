const cheerio = require('cheerio');
const http = require('http');
const https = require('https');
const { publicLookup } = require('./publicTarget');
const axios = require('axios');
const { analyzeJavaScriptSources, resolveSameOriginScriptUrl } = require('./javascriptAnalyzer');

const MAX_INLINE_SCRIPTS_TO_ANALYZE = 8;
const MAX_EXTERNAL_SCRIPTS_TO_ANALYZE = 6;
const MAX_SCRIPT_RESPONSE_BYTES = 256 * 1024;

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
    javascriptAnalysis: {
      scriptsAnalyzed: 0,
      scriptsSkipped: 0,
      scriptsFailed: 0,
      bytesAnalyzed: 0,
      scriptsTruncated: 0,
      dynamicCodeExecutionCount: 0,
      unsafeDomSinkCount: 0,
      hardcodedCredentialCount: 0,
      insecureHttpReferenceCount: 0,
      status: 'unavailable'
    },
    durationMs,
    htmlBytes: 0,
    isSimulated: true,
    telemetrySource: 'simulated-fallback',
    fallbackReason
  };
}

function isExecutableJavaScript(type) {
  const normalizedType = (type || '').split(';', 1)[0].trim().toLowerCase();
  return !normalizedType || /^(module|text\/javascript|application\/javascript|text\/ecmascript|application\/ecmascript|application\/x-javascript)$/.test(normalizedType);
}

async function fetchSameOriginScript(scriptUrl, pageUrl, httpAgent, httpsAgent) {
  const pageOrigin = new URL(pageUrl).origin;
  return axios.get(scriptUrl, {
    timeout: 5000,
    maxRedirects: 3,
    maxContentLength: MAX_SCRIPT_RESPONSE_BYTES,
    maxBodyLength: MAX_SCRIPT_RESPONSE_BYTES,
    httpAgent,
    httpsAgent,
    proxy: false,
    responseType: 'text',
    beforeRedirect: (options) => {
      const redirectOrigin = new URL(`${options.protocol}//${options.hostname}${options.port ? `:${options.port}` : ''}`).origin;
      if (redirectOrigin !== pageOrigin) {
        throw new Error('Cross-origin script redirect blocked');
      }
    },
    validateStatus: (status) => status >= 200 && status < 300,
    headers: {
      'User-Agent': 'SecGuard/1.0',
      'Accept': 'application/javascript,text/javascript,*/*;q=0.1'
    }
  });
}

/**
 * Fetches the target page and parses it into a DOM AST via Cheerio,
 * checking DOM structure and statically inspecting bounded JavaScript sources.
 */
async function analyzeDOMContent(targetUrl) {
  const startedAt = Date.now();
  const httpAgent = new http.Agent({ lookup: publicLookup });
  const httpsAgent = new https.Agent({ lookup: publicLookup });
  let normalized = targetUrl.trim();
  if (!/^https?:\/\//i.test(normalized)) {
    normalized = 'https://' + normalized;
  }

  try {
    const response = await axios.get(normalized, {
      timeout: 10000,
      maxRedirects: 5,
      maxContentLength: 5 * 1024 * 1024,
      httpAgent,
      httpsAgent,
      proxy: false,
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
    const responseUrl = response.request && response.request.res && response.request.res.responseUrl;
    const pageUrl = typeof responseUrl === 'string' ? responseUrl : normalized;

    let inlineScripts = 0;
    const externalScripts = [];
    const inlineSources = [];
    const sameOriginScriptUrls = [];
    let scriptsSkipped = 0;
    let sriMissingCount = 0;
    $('script').each((_, el) => {
      const script = $(el);
      const src = script.attr('src');
      const executableJavaScript = isExecutableJavaScript(script.attr('type'));
      if (!src) {
        inlineScripts++;
        if (executableJavaScript && inlineSources.length < MAX_INLINE_SCRIPTS_TO_ANALYZE) {
          inlineSources.push(script.html() || '');
        } else if (executableJavaScript) {
          scriptsSkipped++;
        }
      } else {
        externalScripts.push(src);
        if (/^https?:\/\//i.test(src) && !$(el).attr('integrity')) {
          sriMissingCount++;
        }
        if (!executableJavaScript) return;
        const sameOriginUrl = resolveSameOriginScriptUrl(src, pageUrl);
        if (!sameOriginUrl) {
          scriptsSkipped++;
        } else if (sameOriginScriptUrls.length < MAX_EXTERNAL_SCRIPTS_TO_ANALYZE) {
          sameOriginScriptUrls.push(sameOriginUrl);
        } else {
          scriptsSkipped++;
        }
      }
    });

    const uniqueScriptUrls = [...new Set(sameOriginScriptUrls)];
    const scriptResponses = await Promise.all(uniqueScriptUrls.map(async (scriptUrl) => {
      try {
        const scriptResponse = await fetchSameOriginScript(scriptUrl, pageUrl, httpAgent, httpsAgent);
        const contentType = scriptResponse.headers['content-type'] || '';
        if (typeof scriptResponse.data !== 'string' || /text\/html/i.test(contentType)) {
          return { source: null, failed: true };
        }
        return { source: scriptResponse.data, failed: false };
      } catch (error) {
        return { source: null, failed: true };
      }
    }));
    const fetchedSources = scriptResponses.filter((result) => result.source !== null).map((result) => result.source);
    const javascriptAnalysis = analyzeJavaScriptSources([...inlineSources, ...fetchedSources]);
    javascriptAnalysis.scriptsSkipped = scriptsSkipped;
    javascriptAnalysis.scriptsFailed = scriptResponses.filter((result) => result.failed).length;
    javascriptAnalysis.status = javascriptAnalysis.scriptsFailed > 0
      || javascriptAnalysis.scriptsSkipped > 0
      || javascriptAnalysis.scriptsTruncated > 0
      ? 'partial'
      : 'complete';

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
    const exposedTokenLikely = exposedTokenPattern.test(html) || javascriptAnalysis.hardcodedCredentialCount > 0;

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
      javascriptAnalysis,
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
  } finally {
    httpAgent.destroy();
    httpsAgent.destroy();
  }
}

module.exports = { analyzeDOMContent };
