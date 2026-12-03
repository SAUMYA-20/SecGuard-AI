/**
 * Deterministic, fully explainable scoring — kept separate from the AI
 * layer on purpose. The AI explains and remediates; it never decides
 * the number, so scores stay reproducible and auditable.
 */
function calculateDeterministicScore(headers = {}, dom = {}) {
  let score = 100;
  const deductions = [];

  if (!headers.csp) {
    score -= 20;
    deductions.push({ item: 'Content-Security-Policy', penalty: 20, reason: 'Missing Content-Security-Policy header' });
  }
  if (!headers.hsts) {
    score -= 15;
    deductions.push({ item: 'Strict-Transport-Security', penalty: 15, reason: 'Missing Strict-Transport-Security (HSTS) header' });
  }
  if (!headers.xFrame) {
    score -= 10;
    deductions.push({ item: 'X-Frame-Options', penalty: 10, reason: 'Missing X-Frame-Options (Clickjacking vulnerability)' });
  }
  if (!headers.xContentTypeOptions) {
    score -= 5;
    deductions.push({ item: 'X-Content-Type-Options', penalty: 5, reason: 'Missing X-Content-Type-Options: nosniff (MIME sniffing)' });
  }
  if (dom.vulnerableJQueryDetected) {
    score -= 20;
    deductions.push({ item: 'Vulnerable jQuery', penalty: 20, reason: 'Outdated jQuery 1.x/2.x detected (Known XSS CVEs)' });
  }
  if (dom.formActionHttp) {
    score -= 15;
    deductions.push({ item: 'Cleartext Form Action', penalty: 15, reason: 'Form action configured over insecure HTTP' });
  }
  if (dom.possibleExposedSecret) {
    score -= 10;
    deductions.push({ item: 'Exposed Secret Token', penalty: 10, reason: 'Potential exposed API key/secret in HTML or analyzed JavaScript' });
  }
  const javascript = dom.javascriptAnalysis || {};
  if (javascript.dynamicCodeExecutionCount > 0) {
    score -= 5;
    deductions.push({ item: 'Dynamic JavaScript Evaluation', penalty: 5, reason: 'Potential eval() or new Function() use detected in analyzed JavaScript' });
  }
  if (javascript.unsafeDomSinkCount > 0) {
    score -= 5;
    deductions.push({ item: 'JavaScript HTML Injection Sink', penalty: 5, reason: 'HTML-writing DOM sink patterns detected in analyzed JavaScript' });
  }
  if (javascript.insecureHttpReferenceCount > 0) {
    score -= 5;
    deductions.push({ item: 'Insecure JavaScript HTTP Reference', penalty: 5, reason: 'Plain HTTP URL literals detected in analyzed JavaScript' });
  }

  score = Math.max(0, Math.min(100, score));
  return { score, deductions };
}

function gradeFromScore(score) {
  if (score >= 90) return 'A';
  if (score >= 75) return 'B';
  if (score >= 60) return 'C';
  if (score >= 40) return 'D';
  return 'F';
}

/**
 * Produces structured security findings with CWE/CVE references,
 * evidence, impact, remediation, and explicit validation status
 * (verified, potential, simulated, or failed).
 */
function buildStructuredFindings(headers = {}, dom = {}) {
  const findings = [];
  const headerStatus = headers.isSimulated ? 'simulated' : 'verified';
  const domStatus = dom.isSimulated ? 'simulated' : 'verified';

  if (!headers.csp) {
    findings.push({
      id: 'missing-csp',
      title: 'Missing Content-Security-Policy (CSP) Header',
      category: 'HTTP Security',
      severity: 'high',
      penalty: 20,
      description: 'The origin response omits the Content-Security-Policy header, leaving browsers without an explicit allowlist for scripts, styles, objects, or frame ancestors.',
      evidence: `HTTP ${headers.statusCode || 200} response from ${headers.finalUrl || 'target'}: content-security-policy header not present`,
      impact: 'Increases blast radius of reflected or stored XSS by allowing arbitrary inline or third-party script execution and session token exfiltration.',
      remediation: "Enforce a strict policy such as: Content-Security-Policy: default-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'",
      references: ['CWE-693', 'OWASP A05:2021', 'W3C CSP Level 3'],
      validationStatus: headerStatus
    });
  }

  if (!headers.hsts) {
    findings.push({
      id: 'missing-hsts',
      title: 'Missing Strict-Transport-Security (HSTS) Header',
      category: 'Transport & TLS',
      severity: 'high',
      penalty: 15,
      description: 'Strict-Transport-Security is not enforced in HTTPS responses, allowing initial plaintext HTTP requests before redirect.',
      evidence: `HTTP ${headers.statusCode || 200} response: strict-transport-security header absent`,
      impact: 'Exposes users on untrusted networks to SSL stripping and Man-in-the-Middle (MITM) downgrade attacks.',
      remediation: 'Add header: Strict-Transport-Security: max-age=31536000; includeSubDomains; preload',
      references: ['CWE-319', 'RFC 6797', 'OWASP A02:2021'],
      validationStatus: headerStatus
    });
  }

  if (!headers.xFrame) {
    findings.push({
      id: 'missing-xfo',
      title: 'Missing X-Frame-Options Clickjacking Guard',
      category: 'HTTP Security',
      severity: 'medium',
      penalty: 10,
      description: 'The response does not restrict iframe embedding via X-Frame-Options.',
      evidence: 'x-frame-options header not present in origin response headers',
      impact: 'Allows malicious third-party sites to overlay transparent iframes over authenticated UI actions (UI redressing / clickjacking).',
      remediation: 'Set X-Frame-Options: DENY (or SAMEORIGIN) alongside CSP frame-ancestors.',
      references: ['CWE-1021', 'RFC 7034'],
      validationStatus: headerStatus
    });
  }

  if (!headers.xContentTypeOptions) {
    findings.push({
      id: 'missing-nosniff',
      title: 'Missing X-Content-Type-Options: nosniff',
      category: 'HTTP Security',
      severity: 'low',
      penalty: 5,
      description: 'Browser MIME type sniffing is not explicitly disabled.',
      evidence: 'x-content-type-options header absent',
      impact: 'Browsers may reinterpret benign content types as executable scripts or stylesheets.',
      remediation: 'Configure server to send X-Content-Type-Options: nosniff on all responses.',
      references: ['CWE-16', 'OWASP A05:2021'],
      validationStatus: headerStatus
    });
  }

  if (!headers.referrerPolicy) {
    findings.push({
      id: 'missing-referrer-policy',
      title: 'Missing Referrer-Policy Header',
      category: 'HTTP Security',
      severity: 'low',
      penalty: 0,
      description: 'No explicit Referrer-Policy is configured; browsers fall back to default referrer leakage rules.',
      evidence: 'referrer-policy header not detected',
      impact: 'Sensitive query parameters or internal route paths may leak in cross-origin Referer headers.',
      remediation: 'Set Referrer-Policy: strict-origin-when-cross-origin',
      references: ['CWE-200', 'W3C Referrer Policy'],
      validationStatus: headerStatus === 'simulated' ? 'simulated' : 'potential'
    });
  }

  if (!headers.permissionsPolicy) {
    findings.push({
      id: 'missing-permissions-policy',
      title: 'Missing Permissions-Policy Header',
      category: 'HTTP Security',
      severity: 'low',
      penalty: 0,
      description: 'Hardware and browser feature permissions (camera, microphone, geolocation) are not explicitly constrained.',
      evidence: 'permissions-policy header not detected',
      impact: 'Embedded third-party scripts or frames may inherit unnecessary browser capability access.',
      remediation: 'Add Permissions-Policy: camera=(), microphone=(), geolocation=()',
      references: ['CWE-284', 'W3C Permissions Policy'],
      validationStatus: headerStatus === 'simulated' ? 'simulated' : 'potential'
    });
  }

  if (headers.tls && headers.tls.authorized === false) {
    findings.push({
      id: 'tls-untrusted-cert',
      title: 'Untrusted or Unverified TLS Certificate Chain',
      category: 'Transport & TLS',
      severity: 'critical',
      penalty: 0,
      description: 'The TLS handshake completed with an untrusted, self-signed, or hostname-mismatched certificate.',
      evidence: `TLS socket authorized=false (${headers.tls.authorizationError || 'untrusted certificate'})`,
      impact: 'Clients cannot cryptographically verify server identity, enabling trivial MITM interception.',
      remediation: 'Provision a valid CA-signed certificate covering the full hostname and intermediate chain.',
      references: ['CWE-295', 'OWASP A02:2021'],
      validationStatus: headerStatus === 'simulated' ? 'simulated' : 'failed'
    });
  }

  if (dom.vulnerableJQueryDetected) {
    findings.push({
      id: 'legacy-jquery',
      title: 'Outdated jQuery 1.x / 2.x Client-Side Library',
      category: 'Client-Side DOM',
      severity: 'critical',
      penalty: 20,
      description: 'DOM AST analysis matched legacy jQuery 1.x or 2.x script references affected by known DOM XSS vulnerabilities.',
      evidence: (dom.externalScriptsSample || []).filter((s) => /jquery[.-][12]\./i.test(s)).join(', ') || 'jQuery 1.x/2.x script tag detected in HTML AST',
      impact: 'Attackers can exploit jQuery.htmlPrefilter or cross-domain AJAX handling to execute arbitrary JavaScript in the victim browser.',
      remediation: 'Upgrade to jQuery 3.7.1+ with Subresource Integrity (SRI) hashes and crossorigin="anonymous".',
      references: ['CVE-2020-11022', 'CVE-2015-9251', 'CWE-79'],
      validationStatus: domStatus
    });
  }

  if (dom.formActionHttp) {
    findings.push({
      id: 'cleartext-form-action',
      title: 'Cleartext HTTP Form Submission Endpoint',
      category: 'Client-Side DOM',
      severity: 'high',
      penalty: 15,
      description: `Detected ${dom.insecureFormActionCount || 1} HTML form(s) configured with an unencrypted http:// action attribute.`,
      evidence: (dom.insecureFormsSample || []).join(', ') || `${dom.insecureFormActionCount || 1} <form action="http://..."> element(s) in DOM`,
      impact: 'User credentials, tokens, or form inputs are transmitted in plaintext over the network regardless of parent page HTTPS.',
      remediation: 'Update all form action attributes to HTTPS endpoints or relative paths served strictly over TLS.',
      references: ['CWE-319', 'OWASP A02:2021'],
      validationStatus: domStatus
    });
  }

  if (dom.possibleExposedSecret) {
    findings.push({
      id: 'exposed-secret-pattern',
      title: 'Potential Exposed Secret or API Token in Browser Source',
      category: 'Client-Side DOM',
      severity: 'high',
      penalty: 10,
      description: 'Pattern analysis flagged a credential-like literal in public HTML or analyzed JavaScript. This heuristic does not determine whether the value is active or sensitive.',
      evidence: 'Credential-like assignment pattern matched; the value is intentionally not included in the report.',
      impact: 'Publicly readable credentials can be harvested by automated scrapers to abuse backend APIs.',
      remediation: 'Move credentials to server-side environment variables and rotate any exposed key immediately.',
      references: ['CWE-798', 'OWASP A07:2021'],
      validationStatus: domStatus === 'simulated' ? 'simulated' : 'potential'
    });
  }

  const javascript = dom.javascriptAnalysis || {};
  if (javascript.dynamicCodeExecutionCount > 0) {
    findings.push({
      id: 'js-dynamic-evaluation',
      title: 'Dynamic JavaScript Evaluation Pattern',
      category: 'Client-Side JavaScript',
      severity: 'medium',
      penalty: 5,
      description: 'Static source inspection found eval() or new Function() patterns. These APIs can turn unsafe input into executable code; review each use and its data flow.',
      evidence: `${javascript.dynamicCodeExecutionCount} dynamic evaluation pattern(s) in analyzed JavaScript`,
      impact: 'If attacker-controlled data reaches these APIs, it can enable arbitrary script execution in users’ browsers.',
      remediation: 'Avoid eval() and new Function(); use structured parsing and safe, explicit operations instead.',
      references: ['CWE-95', 'OWASP A03:2021'],
      validationStatus: domStatus === 'simulated' ? 'simulated' : 'potential'
    });
  }

  if (javascript.unsafeDomSinkCount > 0) {
    findings.push({
      id: 'js-html-injection-sink',
      title: 'HTML-Writing DOM Sink Pattern',
      category: 'Client-Side JavaScript',
      severity: 'medium',
      penalty: 5,
      description: 'Static source inspection found innerHTML/outerHTML assignments, insertAdjacentHTML(), or document.write() calls. A sink is exploitable only if unsafe data reaches it.',
      evidence: `${javascript.unsafeDomSinkCount} HTML-writing DOM sink pattern(s) in analyzed JavaScript`,
      impact: 'Writing untrusted data as HTML can lead to DOM-based cross-site scripting.',
      remediation: 'Prefer textContent and DOM construction APIs; sanitize data with a maintained HTML sanitizer when HTML is required.',
      references: ['CWE-79', 'OWASP DOM-based XSS Prevention Cheat Sheet'],
      validationStatus: domStatus === 'simulated' ? 'simulated' : 'potential'
    });
  }

  if (javascript.insecureHttpReferenceCount > 0) {
    findings.push({
      id: 'js-insecure-http-reference',
      title: 'Plain HTTP URL in Browser JavaScript',
      category: 'Client-Side JavaScript',
      severity: 'medium',
      penalty: 5,
      description: 'A string literal containing an http:// URL was found in analyzed JavaScript. Review whether it is an active endpoint or only documentation/test data.',
      evidence: `${javascript.insecureHttpReferenceCount} plain HTTP URL reference(s) in analyzed JavaScript`,
      impact: 'Requests to these endpoints may be exposed to interception or mixed-content blocking.',
      remediation: 'Use HTTPS endpoints or same-origin relative URLs; remove stale HTTP references if they are not needed.',
      references: ['CWE-319', 'OWASP A02:2021'],
      validationStatus: domStatus === 'simulated' ? 'simulated' : 'potential'
    });
  }

  if ((dom.inlineScriptCount || 0) > 3) {
    findings.push({
      id: 'high-inline-scripts',
      title: `Elevated Inline Script Density (${dom.inlineScriptCount} blocks)`,
      category: 'Client-Side DOM',
      severity: 'medium',
      penalty: 0,
      description: 'Multiple inline <script> blocks make strict Content-Security-Policy enforcement difficult without unsafe-inline.',
      evidence: `Cheerio AST counted ${dom.inlineScriptCount} inline <script> tags and ${dom.externalScriptCount || 0} external scripts`,
      impact: 'Reduces CSP effectiveness against XSS if unsafe-inline is required for application functionality.',
      remediation: 'Externalize inline scripts into static bundles or attach per-request cryptographic CSP nonces.',
      references: ['CWE-79', 'CSP Level 3'],
      validationStatus: domStatus === 'simulated' ? 'simulated' : 'potential'
    });
  }

  return findings;
}

module.exports = { calculateDeterministicScore, gradeFromScore, buildStructuredFindings };
