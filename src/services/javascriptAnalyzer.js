const DYNAMIC_CODE_PATTERN = /\beval\s*\(|\bnew\s+Function\s*\(/g;
const DOM_HTML_SINK_PATTERN = /(?:\.innerHTML\s*\+?=|\.outerHTML\s*\+?=|\.insertAdjacentHTML\s*\(|\bdocument\.write(?:ln)?\s*\()/g;
const CREDENTIAL_LITERAL_PATTERN = /\b(?:api[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token|password)\b\s*[:=]\s*(['"])[^'"]{12,}\1/gi;
const INSECURE_HTTP_PATTERN = /(['"`])http:\/\/[^'"`\s]+/gi;

const MAX_SOURCE_CHARS = 256 * 1024;

function countMatches(source, pattern) {
  pattern.lastIndex = 0;
  let count = 0;
  while (pattern.exec(source)) count++;
  return count;
}

function analyzeJavaScriptSources(sources = []) {
  const analysis = {
    scriptsAnalyzed: 0,
    bytesAnalyzed: 0,
    scriptsTruncated: 0,
    dynamicCodeExecutionCount: 0,
    unsafeDomSinkCount: 0,
    hardcodedCredentialCount: 0,
    insecureHttpReferenceCount: 0
  };

  for (const source of sources) {
    if (typeof source !== 'string' || source.length === 0) continue;

    const boundedSource = source.slice(0, MAX_SOURCE_CHARS);
    if (boundedSource.length < source.length) analysis.scriptsTruncated++;

    analysis.scriptsAnalyzed++;
    analysis.bytesAnalyzed += Buffer.byteLength(boundedSource, 'utf8');
    analysis.dynamicCodeExecutionCount += countMatches(boundedSource, DYNAMIC_CODE_PATTERN);
    analysis.unsafeDomSinkCount += countMatches(boundedSource, DOM_HTML_SINK_PATTERN);
    analysis.hardcodedCredentialCount += countMatches(boundedSource, CREDENTIAL_LITERAL_PATTERN);
    analysis.insecureHttpReferenceCount += countMatches(boundedSource, INSECURE_HTTP_PATTERN);
  }

  return analysis;
}

function resolveSameOriginScriptUrl(scriptSource, pageUrl) {
  try {
    const page = new URL(pageUrl);
    const script = new URL(scriptSource, page);
    if (
      !['http:', 'https:'].includes(script.protocol)
      || script.origin !== page.origin
      || script.username
      || script.password
    ) return null;
    return script.href;
  } catch (error) {
    return null;
  }
}

module.exports = { analyzeJavaScriptSources, resolveSameOriginScriptUrl };
