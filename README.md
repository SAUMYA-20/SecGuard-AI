# SecGuard AI — Autonomous Security Auditing Platform (Developer Pro Edition)

SecGuard AI is a distributed, multi-vector security auditing platform designed for developers and DevSecOps teams. It evaluates web surfaces across transport-layer cryptography, HTTP security headers, client-side DOM structure, and bounded static JavaScript patterns, combining deterministic scoring with **Google Gemini 3.6** contextual reasoning.

---

## 🎯 How to Use the Platform

1. **Enter Target URL**: Type any domain or URL (e.g. `https://github.com`, `cloudflare.com`, or your application endpoint) or click a quick preset.
2. **Dispatch Audit**: Click **Dispatch Audit 🚀**. SecGuard immediately initiates asynchronous multi-vector telemetry probes.
3. **Inspect Real-Time Pipeline**: Watch the 6-stage telemetry probe execute across TLS handshakes, Cheerio DOM extraction, bounded JavaScript source checks, and scoring.
4. **Review Deterministic Score**: An objective 0-100 rubric detailing exact point deductions for verified vulnerabilities.
5. **Read Dynamic Gemini 3.6 AI Reasoning**: Plain-English executive summaries and tailored code snippets generated specifically for the detected flaws (HTML form fixes, script updates, or server directives).
6. **Track Drift & Export**: Visualize historical score drift across time and export high-resolution Executive Security Audit Reports in PDF format with visual charts and tables.

---

## ⚙️ How SecGuard Works (Under the Hood)

```
Target URL ──► Express API Gateway ──► Asynchronous BullMQ / Queue Broker
                                                    │
        ┌───────────────────────────────────────────┴───────────────────────────────────────────┐
        ▼                                           ▼                                           ▼
 [TLS 1.3 & Ciphers]                      [Cheerio DOM AST Parse]                    [HTTP Security Headers]
  - Protocol version                       - Inline script density                    - CSP Level 3
  - Cipher suites                          - Legacy jQuery CVEs                       - Strict-Transport-Security
  - Certificate validity                   - Cleartext form actions                   - X-Frame-Options (XFO)
        │                                           │                                           │
        └───────────────────────────────────────────┬───────────────────────────────────────────┘
                                                    ▼
                               [Deterministic 100-Point Scoring Engine]
                                                    ▼
                                [Google Gemini 3.6 Reasoning Layer]
                              (Plain-English + Tailored Fix Snippets)
                                                    ▼
                                  [MongoDB Atlas Time-Series Drift]
```

---

## 🛡️ Evaluated Security Vectors

- **Content-Security-Policy (CSP)**: Blocks Cross-Site Scripting (XSS) and data injection.
- **Strict-Transport-Security (HSTS)**: Enforces HTTPS and blocks Man-in-the-Middle (MITM) downgrade attacks.
- **X-Frame-Options (XFO)**: Blocks UI Redressing and Clickjacking attacks.
- **X-Content-Type-Options**: Enforces `nosniff` to stop MIME confusion exploits.
- **Referrer-Policy**: Controls sensitive referrer URL parameter leakage.
- **Permissions-Policy**: Restricts unauthorized hardware API access (camera, microphone, geolocation).
- **TLS 1.3 Ciphers**: Audits active cipher suites and Perfect Forward Secrecy (PFS).
- **DOM & JavaScript Source Checks**: Reviews inline and same-origin JavaScript for dynamic evaluation, HTML-writing DOM sinks, credential-like literals, and plain HTTP URLs. Third-party scripts are not fetched; source inspection is bounded and pattern matches require manual review.

---

## 🚀 Execution & Quickstart

```bash
# 1. Install dependencies
npm install

# 2. Start platform
npm start
```
Open **[http://localhost:4000](http://localhost:4000)** for the SecGuard landing page. Use **Run an audit** to open the audit console, or visit **[http://localhost:4000/dashboard.html](http://localhost:4000/dashboard.html)** directly.

### Public GitHub repository scans

The Repository Audit screen accepts a public GitHub repository root URL, shallow-clones it to a temporary server directory, runs read-only checks, and removes the temporary checkout afterward. It does not execute project scripts or send source to a scanning service. Git must be installed on the server. No scan token or `REPOSITORY_SCAN_ROOT` is required.

Anonymous scans are limited to 3 requests per IP every 15 minutes, with at most 2 scans running at once per server process. Branch links, subdirectory links, and private repositories are not supported. The scan reports a small set of heuristic source patterns and dependency counts; it does not perform CVE database matching. For a multi-instance public deployment, configure shared rate-limit storage and network-level resource limits.

### Asynchronous website audits

BullMQ uses Redis for asynchronous website audit jobs when Redis is available. Without Redis, audits still run asynchronously in the current server process using an in-memory fallback; those jobs are lost if the process restarts. Redis is optional for scans, but enables a durable queue. Start the local Redis service with `docker compose up -d redis`.

Set `TRUST_PROXY` to the trusted reverse-proxy hop count when deployed behind a proxy so per-IP limits use the client address correctly.
