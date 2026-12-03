const { GoogleGenAI } = require('@google/genai');

function getGenAIClient() {
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey.trim() === '' || apiKey.startsWith('AQ.')) {
    return null;
  }
  return new GoogleGenAI({ apiKey });
}

function timeoutPromise(ms) {
  return new Promise((_, reject) =>
    setTimeout(() => reject(new Error('AI inference timeout')), ms)
  );
}

/**
 * Deterministic DevSecOps intelligence engine when offline or if API key is not present.
 * Generates tailored, non-generic vulnerability breakdowns and direct code patches.
 */
function generateFallbackInsights(auditPayload) {
  const { url = 'Target Surface', score = 100, headers = {}, domAnalysis = {} } = auditPayload;
  const issues = [];

  if (!headers.csp) {
    issues.push({
      vector: 'Content-Security-Policy (CSP Level 3)',
      severity: 'HIGH (CVSS 7.5)',
      mechanics: 'The absence of a Content-Security-Policy header allows the browser to execute unvetted third-party scripts, stylesheets, and iframes from any origin. An attacker discovering any XSS reflection or stored injection flaw can immediately exfiltrate session cookies and DOM localStorage secrets.',
      fixTitle: 'Implement Strict Content-Security-Policy',
      fixCode: `# Nginx Web Server Directive:
add_header Content-Security-Policy "default-src 'self'; script-src 'self' https://trustedscripts.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'self';" always;

# Apache (.htaccess / httpd.conf):
Header always set Content-Security-Policy "default-src 'self'; script-src 'self'; frame-ancestors 'none';"`,
      fixLang: 'nginx'
    });
  }

  if (!headers.hsts) {
    issues.push({
      vector: 'Strict-Transport-Security (HSTS - RFC 6797)',
      severity: 'HIGH (CVSS 7.4)',
      mechanics: 'Without HSTS, initial client connections over HTTP are vulnerable to SSL Stripping and ARP spoofing attacks on untrusted networks (e.g. public Wi-Fi). Attackers intercept unencrypted HTTP requests before the 301 redirect to HTTPS completes.',
      fixTitle: 'Enforce HSTS with SubDomain Preloading',
      fixCode: `# Nginx Web Server Directive:
add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;

# Apache .htaccess Directive:
Header always set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"`,
      fixLang: 'nginx'
    });
  }

  if (!headers.xFrame) {
    issues.push({
      vector: 'X-Frame-Options (Clickjacking Protection)',
      severity: 'MEDIUM (CVSS 5.4)',
      mechanics: 'The website permits third-party websites to frame pages within invisible `<iframe>` elements. Attackers overlay deceptive UI elements to trick authenticated users into executing unintended clicks (e.g., deleting accounts, transferring funds, or changing settings).',
      fixTitle: 'Enforce Frame Ancestor Lockdown',
      fixCode: `# Nginx Web Server Directive:
add_header X-Frame-Options "DENY" always;

# Express.js (Helmet Middleware):
app.use(helmet.frameguard({ action: 'deny' }));`,
      fixLang: 'nginx'
    });
  }

  if (!headers.xContentTypeOptions) {
    issues.push({
      vector: 'X-Content-Type-Options (MIME Sniffing Prevention)',
      severity: 'LOW (CVSS 3.7)',
      mechanics: 'Browsers may disregard declared MIME types and sniff file contents, attempting to execute user-uploaded media (such as images with embedded script tags) as JavaScript in the origin context.',
      fixTitle: 'Disable Browser MIME Sniffing',
      fixCode: `# Nginx Directive:
add_header X-Content-Type-Options "nosniff" always;

# Express.js (Helmet Middleware):
app.use(helmet.noSniff());`,
      fixLang: 'nginx'
    });
  }

  if (domAnalysis.vulnerableJQueryDetected) {
    issues.push({
      vector: 'Legacy jQuery 1.x / 2.x Library (CVE-2015-9251, CVE-2020-11022)',
      severity: 'CRITICAL (CVSS 8.2)',
      mechanics: 'Client-side DOM inspection detected legacy jQuery versions vulnerable to Cross-Site Scripting (XSS) via jQuery.htmlPrefilter and cross-domain $.ajax requests without dataType. Attackers can execute arbitrary JavaScript in the user context.',
      fixTitle: 'Upgrade to Modern jQuery with Subresource Integrity (SRI)',
      fixCode: `<!-- Replace legacy jQuery tag in HTML: -->
<script 
  src="https://code.jquery.com/jquery-3.7.1.min.js" 
  integrity="sha256-/JqT3SQfawRcv/BIHPThkBvs0OEvtFFmqPF/lYI/Cxo=" 
  crossorigin="anonymous">
</script>`,
      fixLang: 'html'
    });
  }

  if (domAnalysis.formActionHttp) {
    issues.push({
      vector: 'Unencrypted Form Action (Cleartext HTTP Transmission)',
      severity: 'HIGH (CVSS 7.2)',
      mechanics: 'A form submission endpoint transmits user input over unencrypted HTTP (http://). Even if the page itself was loaded over HTTPS, form payloads (passwords, tokens, personal data) will be broadcast in cleartext across the network.',
      fixTitle: 'Update Form Action to Secure HTTPS Endpoint',
      fixCode: `<!-- Ensure all form targets submit to HTTPS: -->
<form action="https://${url.replace(/^https?:\/\//, '')}/api/submit" method="POST">
  <!-- Input fields -->
</form>`,
      fixLang: 'html'
    });
  }

  if (domAnalysis.inlineScriptCount > 3) {
    issues.push({
      vector: `High Inline Script Density (${domAnalysis.inlineScriptCount} inline scripts detected)`,
      severity: 'MEDIUM (CVSS 4.3)',
      mechanics: "Multiple raw `<script>` blocks scattered throughout the HTML document prevent the enforcement of a strict CSP without using 'unsafe-inline', widening the exploitation window for reflected/stored XSS.",
      fixTitle: 'Externalize Scripts or Implement Cryptographic CSP Nonces',
      fixCode: `// In Node.js / Express with Helmet:
const crypto = require('crypto');
app.use((req, res, next) => {
  res.locals.cspNonce = crypto.randomBytes(16).toString('base64');
  res.setHeader("Content-Security-Policy", "script-src 'self' 'nonce-" + res.locals.cspNonce + "'");
  next();
});`,
      fixLang: 'javascript'
    });
  }

  let output = `### 1. Executive Threat & Posture Assessment
Target **${url}** underwent a multi-vector surface analysis, achieving a deterministic security rating of **${score}/100** (${score >= 85 ? 'LOW RISK / ROBUST' : score >= 65 ? 'MODERATE RISK / HARDENING REQUIRED' : 'ELEVATED RISK / CRITICAL VULNERABILITIES IDENTIFIED'}).

`;

  if (issues.length === 0) {
    output += `The surface exhibits strong defense-in-depth posture. Primary transport-layer encryption parameters, RFC security headers, and client-side DOM execution checks align with OWASP Top 10 and NIST SP 800-53 guidance.

### 2. Multi-Vector Threat Analysis
No primary deductions were identified in the public surface telemetry.

### 3. Proactive Zero-Trust Recommendations
- Implement automated Subresource Integrity (SRI) on all external CDN assets.
- Integrate automated pre-commit DevSecOps linting (e.g., Semgrep, Snyk) into CI/CD pipelines.
- Establish continuous certificate transparency monitoring.`;
    return output;
  }

  output += `Inspection identified **${issues.length} distinct security finding${issues.length > 1 ? 's' : ''}** impacting client-side DOM integrity, transport security, and browser execution boundaries.

`;

  output += `### 2. Multi-Vector Vulnerability Breakdown & Threat Modeling\n\n`;
  issues.forEach((item, idx) => {
    output += `#### ${idx + 1}. ${item.vector}\n`;
    output += `- **Severity Rating**: \`${item.severity}\`\n`;
    output += `- **Threat Mechanics**: ${item.mechanics}\n\n`;
  });

  output += `### 3. Targeted DevSecOps Remediation & Implementation Patches\n\n`;
  issues.forEach((item) => {
    output += `#### Remediation: ${item.fixTitle}\n`;
    output += `\`\`\`${item.fixLang}\n${item.fixCode}\n\`\`\`\n\n`;
  });

  output += `### 4. Zero-Trust Architecture Roadmap\n`;
  output += `- **Subresource Integrity (SRI)**: Enforce cryptographic SHA-384/512 hashes on all external scripts.\n`;
  output += `- **DNS CAA Records**: Publish Certificate Authority Authorization records to restrict unauthorized SSL certificate issuance.\n`;
  output += `- **CSP Nonce Automation**: Replace inline script blocks with cryptographically randomized nonces in server middleware.`;

  return output;
}

/**
 * Generates AI insights and returns explicit provenance metadata
 * ('gemini' vs 'rule-based-fallback') alongside duration.
 */
async function generateAIEngineeredInsightsWithMeta(auditPayload) {
  const startedAt = Date.now();
  const apiKey = process.env.GEMINI_API_KEY;
  if (!apiKey || apiKey.trim() === '' || apiKey.startsWith('AQ.')) {
    return {
      text: generateFallbackInsights(auditPayload),
      source: 'rule-based-fallback',
      model: 'deterministic-rule-engine',
      durationMs: Math.max(1, Date.now() - startedAt)
    };
  }

  const ai = getGenAIClient();
  if (!ai) {
    return {
      text: generateFallbackInsights(auditPayload),
      source: 'rule-based-fallback',
      model: 'deterministic-rule-engine',
      durationMs: Math.max(1, Date.now() - startedAt)
    };
  }

  const prompt = `You are a Principal DevSecOps Architect and Senior Application Security Auditor for SecGuard AI.
Conduct a rigorous, highly detailed security assessment for target: ${auditPayload.url}

=== TELEMETRY SUMMARY ===
Target URL: ${auditPayload.url}
Deterministic Score: ${auditPayload.score}/100

Scan Telemetry Data:
- HTTP Security Headers & TLS Cryptography:
${JSON.stringify(auditPayload.headers, null, 2)}

- DOM AST & Client-Side Findings:
${JSON.stringify(auditPayload.domAnalysis, null, 2)}

=== YOUR DETAILED AUDIT INSTRUCTIONS ===
Deliver an in-depth, professional security analysis structured with the following exact markdown sections (avoid emojis in headings):

### 1. Executive Threat & Posture Assessment
- Provide a comprehensive, technical executive briefing analyzing the overall surface attack surface and security resilience.
- Evaluate the risk tier (Critical, High, Medium, Low) based on the observed data.
- Explain how these findings impact compliance frameworks (e.g. OWASP Top 10, PCI-DSS 4.0, SOC 2 Type II).

### 2. Multi-Vector Vulnerability Breakdown & Threat Modeling
For each identified flaw (missing header, outdated JS library, cleartext form, TLS weakness):
- **Vulnerability Mechanics**: Explain how an adversary could exploit this gap in a real-world scenario.
- **CVSS v3.1 Severity Rating**: Provide approximate severity rating.
- **Blast Radius & Data Exposure**: What assets (cookies, tokens, credentials, DOM context) are vulnerable.

If no vulnerabilities are detected, analyze the positive hardening posture and provide proactive defense-in-depth recommendations.

### 3. Targeted DevSecOps Remediation & Implementation Patches
Provide tailored, copy-paste ready code patches ONLY for the identified issues:
- **Server Configuration Directives**: Exact Nginx, Apache, or Node.js Helmet snippets for any missing headers.
- **Client-Side / HTML Hardening**: Exact script upgrade snippets or HTTPS form action fixes.
- **Verification Command**: Provide a \`curl -I\` command to verify the remediation once deployed.

### 4. Zero-Trust Architecture & Proactive Roadmap
- Provide 2-3 forward-looking architectural best practices (Subresource Integrity, DNS CAA records, CSP Nonce pipelines, automated CI/CD SAST scanning).

Format in clean, structured Markdown with code fences (\`\`\`nginx, \`\`\`html, \`\`\`javascript, \`\`\`bash).`;

  const configuredModel = process.env.GEMINI_MODEL || 'gemini-3.6';
  const modelsToTry = [
    configuredModel,
    'gemini-3.6-flash',
    'gemini-2.0-flash',
    'gemini-1.5-flash',
    'gemini-1.5-pro'
  ];

  for (const model of modelsToTry) {
    try {
      const response = await Promise.race([
        ai.models.generateContent({
          model,
          contents: prompt
        }),
        timeoutPromise(7000)
      ]);

      if (response && response.text) {
        return {
          text: response.text,
          source: 'gemini',
          model,
          durationMs: Math.max(1, Date.now() - startedAt)
        };
      }
    } catch (err) {
      console.warn(`[aiAgent] Gemini model ${model} notice:`, err.message);
    }
  }

  console.log('[aiAgent] Employing dynamic synthesized DevSecOps generator.');
  return {
    text: generateFallbackInsights(auditPayload),
    source: 'rule-based-fallback',
    model: 'deterministic-rule-engine',
    durationMs: Math.max(1, Date.now() - startedAt)
  };
}

async function generateAIEngineeredInsights(auditPayload) {
  const res = await generateAIEngineeredInsightsWithMeta(auditPayload);
  return res.text;
}

function buildContextCitations(auditContext = {}) {
  const citations = [];
  const h = auditContext.headers || {};
  const d = auditContext.domAnalysis || {};
  if (auditContext.url) {
    citations.push({ label: 'Live Telemetry', detail: `${auditContext.url} (${auditContext.score ?? '--'}/100)` });
  }
  if (!h.csp) citations.push({ label: 'CWE-693 / CSP Level 3', detail: 'Content-Security-Policy missing' });
  if (!h.hsts) citations.push({ label: 'RFC 6797 / CWE-319', detail: 'Strict-Transport-Security missing' });
  if (!h.xFrame) citations.push({ label: 'RFC 7034 / CWE-1021', detail: 'X-Frame-Options missing' });
  if (d.vulnerableJQueryDetected) citations.push({ label: 'CVE-2020-11022', detail: 'Outdated jQuery detected' });
  if (d.formActionHttp) citations.push({ label: 'CWE-319', detail: 'Cleartext HTTP form action' });
  return citations;
}

/**
 * Conversational AI Security Copilot: allows the user to continue chatting,
 * asking follow-up questions, requesting stack-specific code fixes.
 */
async function chatWithSecurityAgent({ userMessage, auditContext = {}, conversationHistory = [] }) {
  const targetUrl = auditContext.url || 'Audited Web Surface';
  const score = auditContext.score !== undefined ? auditContext.score : 85;
  const grade = auditContext.grade || 'B';
  const headers = auditContext.headers || {};
  const domAnalysis = auditContext.domAnalysis || {};
  const citations = buildContextCitations(auditContext);

  const apiKey = process.env.GEMINI_API_KEY;
  const ai = getGenAIClient();

  if (apiKey && !apiKey.startsWith('AQ.') && ai) {
    const historyText = conversationHistory
      .map(turn => `${turn.role === 'user' ? 'User' : 'SecGuard Copilot'}: ${turn.content}`)
      .join('\n');

    const prompt = `You are SecGuard AI Copilot, an elite DevSecOps & Application Security Architect.
You are in an active interactive consultation with a developer regarding: ${targetUrl}.

=== AUDIT CONTEXT ===
- Target URL: ${targetUrl}
- Deterministic Security Score: ${score}/100 (Grade: ${grade})
- HTTP Security Headers: ${JSON.stringify(headers, null, 2)}
- DOM AST & Script Findings: ${JSON.stringify(domAnalysis, null, 2)}

=== CONVERSATION HISTORY ===
${historyText || 'No prior messages in this session.'}

=== USER'S NEW QUESTION ===
${userMessage}

=== INSTRUCTIONS FOR YOUR ANSWER ===
1. Be directly actionable, technical, concise, and helpful. Do not use emojis.
2. Provide exact production code snippets (with syntax highlighting: \`\`\`nginx, \`\`\`javascript, \`\`\`yaml, \`\`\`bash, etc.) tailored to the stack mentioned.
3. Reference relevant standards (OWASP, CWE, RFC) where applicable.
4. Format in clean Markdown with headings, lists, and language-tagged code blocks.`;

    const modelsToTry = [
      process.env.GEMINI_MODEL || 'gemini-3.6',
      'gemini-3.6-flash',
      'gemini-2.0-flash',
      'gemini-1.5-flash'
    ];

    for (const model of modelsToTry) {
      try {
        const response = await Promise.race([
          ai.models.generateContent({
            model,
            contents: prompt
          }),
          timeoutPromise(9000)
        ]);

        if (response && response.text) {
          return {
            reply: response.text,
            model,
            source: 'gemini',
            citations
          };
        }
      } catch (err) {
        console.warn(`[aiAgent:chat] Gemini model ${model} notice:`, err.message);
      }
    }
  }

  const q = userMessage.toLowerCase();
  let fallbackReply = '';

  if (q.includes('express') || q.includes('helmet') || q.includes('node')) {
    fallbackReply = `### Express.js & Helmet Hardening Suite for \`${targetUrl}\`

Use **Helmet.js** middleware to enforce missing browser isolation and transport headers:

\`\`\`javascript
const express = require('express');
const helmet = require('helmet');
const app = express();

app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc: ["'self'", "https://cdn.jsdelivr.net"],
      styleSrc: ["'self'", "'unsafe-inline'", "https://fonts.googleapis.com"],
      fontSrc: ["'self'", "https://fonts.gstatic.com"],
      imgSrc: ["'self'", "data:", "https:"],
      objectSrc: ["'none'"],
      frameAncestors: ["'none'"],
      upgradeInsecureRequests: [],
    },
  },
  hsts: {
    maxAge: 31536000,
    includeSubDomains: true,
    preload: true,
  },
  frameguard: { action: 'deny' },
  noSniff: true,
  referrerPolicy: { policy: 'strict-origin-when-cross-origin' },
}));
\`\`\`

#### Verification Command
\`\`\`bash
curl -I http://localhost:4000
\`\`\``;
  } else if (q.includes('nginx') || q.includes('docker')) {
    fallbackReply = `### Nginx Security Directives for \`${targetUrl}\`

Add these directives inside your \`server {}\` block in \`nginx.conf\`:

\`\`\`nginx
server {
    listen 443 ssl http2;
    server_name ${targetUrl.replace(/^https?:\/\//, '')};

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
    add_header X-Frame-Options "DENY" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header Content-Security-Policy "default-src 'self'; script-src 'self' https:; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; object-src 'none';" always;
    add_header Referrer-Policy "strict-origin-when-cross-origin" always;
    add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;
}
\`\`\`

Reload Nginx safely without downtime:
\`\`\`bash
nginx -t && nginx -s reload
\`\`\``;
  } else if (q.includes('kubernetes') || q.includes('k8s') || q.includes('ingress')) {
    fallbackReply = `### Kubernetes Ingress Annotations for \`${targetUrl}\`

For **ingress-nginx**, apply security headers at the Ingress layer:

\`\`\`yaml
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: secguard-ingress
  annotations:
    nginx.ingress.kubernetes.io/configuration-snippet: |
      more_set_headers "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload";
      more_set_headers "X-Frame-Options: DENY";
      more_set_headers "X-Content-Type-Options: nosniff";
      more_set_headers "Content-Security-Policy: default-src 'self'; frame-ancestors 'none';";
      more_set_headers "Referrer-Policy: strict-origin-when-cross-origin";
spec:
  rules:
  - host: ${targetUrl.replace(/^https?:\/\//, '')}
    http:
      paths:
      - path: /
        pathType: Prefix
        backend:
          service:
            name: web-service
            port:
              number: 80
\`\`\``;
  } else if (q.includes('csp') || q.includes('stripe') || q.includes('font')) {
    fallbackReply = `### Strict Content-Security-Policy (Fonts & Stripe Compatible)

This policy isolates execution while permitting Google Fonts and Stripe.js:

\`\`\`nginx
add_header Content-Security-Policy "default-src 'self'; script-src 'self' https://js.stripe.com; frame-src https://js.stripe.com https://hooks.stripe.com; connect-src 'self' https://api.stripe.com; style-src 'self' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com; img-src 'self' data: https:; object-src 'none'; base-uri 'self'; frame-ancestors 'none';" always;
\`\`\`

- Restrict \`script-src\` strictly to \`'self'\` and \`https://js.stripe.com\` (avoid \`unsafe-inline\`).
- Monitor violations initially with \`Content-Security-Policy-Report-Only\`.`;
  } else if (q.includes('clickjack') || q.includes('x-frame') || q.includes('iframe')) {
    fallbackReply = `### Threat Model: Clickjacking & UI Redressing

#### Attack Mechanics
An adversary embeds \`${targetUrl}\` inside an invisible \`<iframe>\` (\`opacity: 0.0001\`) positioned over a decoy button, hijacking authenticated user clicks.

\`\`\`html
<iframe src="${targetUrl}/settings" style="opacity:0.0001; position:absolute; z-index:2;"></iframe>
\`\`\`

#### Definitive Remediation
Deploy both \`X-Frame-Options: DENY\` and CSP \`frame-ancestors 'none'\`:
\`\`\`nginx
add_header X-Frame-Options "DENY" always;
add_header Content-Security-Policy "frame-ancestors 'none';" always;
\`\`\``;
  } else {
    fallbackReply = `### SecGuard Rule-Based Security Guidance for \`${targetUrl}\`

Regarding your inquiry: **"${userMessage}"**

Current posture context for **${targetUrl}**: **${score}/100 (Grade ${grade})**.

1. **Priority Hardening**: Ensure \`Content-Security-Policy\`, \`Strict-Transport-Security\`, and \`X-Frame-Options\` are emitted by your edge proxy or application middleware.
2. **Client-Side Hygiene**: Eliminate \`http://\` form targets, upgrade legacy jQuery 1.x/2.x dependencies, and enforce Subresource Integrity (SRI) on CDN scripts.
3. **Verification**: Inspect live response headers with \`curl -I ${targetUrl}\`.

Ask for specific configs (e.g., *"Express Helmet middleware"*, *"Nginx headers config"*, *"Kubernetes Ingress YAML"*, or *"Strict CSP for Stripe"*).`;
  }

  return {
    reply: fallbackReply,
    model: 'deterministic-rule-engine',
    source: 'rule-based-fallback',
    citations
  };
}

module.exports = {
  generateAIEngineeredInsights,
  generateAIEngineeredInsightsWithMeta,
  generateFallbackInsights,
  chatWithSecurityAgent
};
