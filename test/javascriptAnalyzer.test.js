const assert = require('node:assert/strict');
const test = require('node:test');
const {
  analyzeJavaScriptSources,
  resolveSameOriginScriptUrl
} = require('../src/services/javascriptAnalyzer');
const {
  buildStructuredFindings,
  calculateDeterministicScore
} = require('../src/services/scoringEngine');

test('detects risky JavaScript patterns without returning source text', () => {
  const source = [
    'eval(userInput);',
    'new Function("return 1");',
    'element.innerHTML = value;',
    'document.write(value);',
    'const apiKey = "abcdefghijklmnop";',
    'fetch("http://api.example.test/data");'
  ].join('\n');

  assert.deepEqual(analyzeJavaScriptSources([source]), {
    scriptsAnalyzed: 1,
    bytesAnalyzed: Buffer.byteLength(source, 'utf8'),
    scriptsTruncated: 0,
    dynamicCodeExecutionCount: 2,
    unsafeDomSinkCount: 2,
    hardcodedCredentialCount: 1,
    insecureHttpReferenceCount: 1
  });
});

test('reports clean JavaScript with no heuristic matches', () => {
  assert.deepEqual(analyzeJavaScriptSources(['const total = 2 + 3;']), {
    scriptsAnalyzed: 1,
    bytesAnalyzed: Buffer.byteLength('const total = 2 + 3;', 'utf8'),
    scriptsTruncated: 0,
    dynamicCodeExecutionCount: 0,
    unsafeDomSinkCount: 0,
    hardcodedCredentialCount: 0,
    insecureHttpReferenceCount: 0
  });
});

test('bounds analyzed source size and only resolves same-origin HTTP scripts', () => {
  const oversizedSource = 'a'.repeat(256 * 1024 + 1);
  const analysis = analyzeJavaScriptSources([oversizedSource]);

  assert.equal(analysis.scriptsTruncated, 1);
  assert.equal(analysis.bytesAnalyzed, 256 * 1024);
  assert.equal(resolveSameOriginScriptUrl('/assets/app.js', 'https://example.test/'), 'https://example.test/assets/app.js');
  assert.equal(resolveSameOriginScriptUrl('https://cdn.example.test/app.js', 'https://example.test/'), null);
  assert.equal(resolveSameOriginScriptUrl('javascript:alert(1)', 'https://example.test/'), null);
  assert.equal(resolveSameOriginScriptUrl('https://user:pass@example.test/app.js', 'https://example.test/'), null);
});

test('scores JavaScript pattern matches and labels them as potential findings', () => {
  const dom = {
    javascriptAnalysis: {
      dynamicCodeExecutionCount: 1,
      unsafeDomSinkCount: 2,
      hardcodedCredentialCount: 0,
      insecureHttpReferenceCount: 1
    }
  };
  const score = calculateDeterministicScore(
    {
      csp: true,
      hsts: true,
      xFrame: true,
      xContentTypeOptions: true,
      referrerPolicy: true,
      permissionsPolicy: true
    },
    dom
  );
  const findings = buildStructuredFindings({
    csp: true,
    hsts: true,
    xFrame: true,
    xContentTypeOptions: true,
    referrerPolicy: true,
    permissionsPolicy: true
  }, dom);

  assert.equal(score.score, 85);
  assert.deepEqual(findings.map((finding) => finding.id), [
    'js-dynamic-evaluation',
    'js-html-injection-sink',
    'js-insecure-http-reference'
  ]);
  assert.ok(findings.every((finding) => finding.validationStatus === 'potential'));
});
