(function () {
  function escapeHtml(str) {
    return String(str || '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;');
  }

  // Single-pass tokenizer so injected <span> tags are never re-processed
  function highlightCode(rawCode) {
    const tokenRe = /((?:^|\n)\s*#[^\n]*|(?:^|\s)\/\/[^\n]*)|("(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*')|\b(const|let|var|require|return|async|await|function|add_header|Header|always|set|server|listen|location|apiVersion|kind|metadata|spec|rules|backend|service|app|use|helmet|curl|nginx)\b|\b(\d+)\b/g;
    let out = '';
    let lastIdx = 0;
    let match;

    while ((match = tokenRe.exec(rawCode)) !== null) {
      if (match.index > lastIdx) {
        out += escapeHtml(rawCode.slice(lastIdx, match.index));
      }
      const [full, comment, str, kw, num] = match;
      if (comment) {
        out += `<span class="tok-com">${escapeHtml(comment)}</span>`;
      } else if (str) {
        out += `<span class="tok-str">${escapeHtml(str)}</span>`;
      } else if (kw) {
        out += `<span class="tok-kw">${escapeHtml(kw)}</span>`;
      } else if (num) {
        out += `<span class="tok-num">${escapeHtml(num)}</span>`;
      } else {
        out += escapeHtml(full);
      }
      lastIdx = tokenRe.lastIndex;
    }

    if (lastIdx < rawCode.length) {
      out += escapeHtml(rawCode.slice(lastIdx));
    }
    return out;
  }

  window.copyCodeBlock = function (btn) {
    const wrap = btn.closest('.code-block-wrap');
    const codeEl = wrap ? wrap.querySelector('code') : null;
    if (!codeEl) return;
    navigator.clipboard.writeText(codeEl.innerText).then(() => {
      const prev = btn.innerHTML;
      btn.innerHTML = `${window.lucideIcon('check', 12)} Copied`;
      setTimeout(() => { btn.innerHTML = prev; }, 1600);
    });
  };

  window.renderMarkdown = function (text, options = {}) {
    if (!text) return '';
    const { includeCopy = true } = options;

    const codeBlocks = [];
    let processed = String(text).replace(/```([\w-]*)\n?([\s\S]*?)```/g, (match, lang, code) => {
      const idx = codeBlocks.length;
      const cleanLang = (lang || 'config').trim();
      const highlighted = highlightCode(code.trim());
      const copyBtn = includeCopy
        ? `<button type="button" class="copy-btn" onclick="copyCodeBlock(this)">${window.lucideIcon('copy', 12)} Copy</button>`
        : '';
      codeBlocks.push(
        `<div class="code-block-wrap"><div class="code-block-bar"><span>${escapeHtml(cleanLang)}</span>${copyBtn}</div><pre><code>${highlighted}</code></pre></div>`
      );
      return `__CODE_BLOCK_${idx}__`;
    });

    const inlineCodes = [];
    processed = processed.replace(/`([^`\n]+)`/g, (match, code) => {
      const idx = inlineCodes.length;
      inlineCodes.push(`<code>${escapeHtml(code)}</code>`);
      return `__INLINE_CODE_${idx}__`;
    });

    processed = escapeHtml(processed);

    processed = processed
      .replace(/^#### (.*$)/gim, '<h4>$1</h4>')
      .replace(/^### (.*$)/gim, '<h3>$1</h3>')
      .replace(/^## (.*$)/gim, '<h2>$1</h2>')
      .replace(/^# (.*$)/gim, '<h1>$1</h1>');

    processed = processed
      .replace(/\*\*(.*?)\*\*/g, '<strong>$1</strong>')
      .replace(/\*(.*?)\*/g, '<em>$1</em>');

    const lines = processed.split('\n');
    const out = [];
    let inUl = false;
    let inOl = false;

    const closeLists = () => {
      if (inUl) { out.push('</ul>'); inUl = false; }
      if (inOl) { out.push('</ol>'); inOl = false; }
    };

    for (const rawLine of lines) {
      const ulMatch = rawLine.match(/^\s*[-*]\s+(.*)$/);
      const olMatch = rawLine.match(/^\s*\d+\.\s+(.*)$/);
      if (ulMatch) {
        if (inOl) { out.push('</ol>'); inOl = false; }
        if (!inUl) { out.push('<ul>'); inUl = true; }
        out.push(`<li>${ulMatch[1]}</li>`);
      } else if (olMatch) {
        if (inUl) { out.push('</ul>'); inUl = false; }
        if (!inOl) { out.push('<ol>'); inOl = true; }
        out.push(`<li>${olMatch[1]}</li>`);
      } else {
        closeLists();
        const trimmed = rawLine.trim();
        if (!trimmed) {
          continue;
        } else if (/^<h[1-4]>/.test(trimmed) || /^__CODE_BLOCK_\d+__$/.test(trimmed)) {
          out.push(trimmed);
        } else {
          out.push(`<p>${trimmed}</p>`);
        }
      }
    }
    closeLists();

    let html = out.join('\n');
    inlineCodes.forEach((snippet, i) => {
      html = html.replace(`__INLINE_CODE_${i}__`, snippet);
    });
    codeBlocks.forEach((block, i) => {
      html = html.replace(`__CODE_BLOCK_${i}__`, block);
    });

    return html;
  };
})();
