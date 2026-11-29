// Builds site/docs.html from docs/SELF_HOSTING.md, so the guide on GitHub and on the website are
// always the same text. No dependencies: it understands exactly the Markdown the guide uses
// (headings, paragraphs, bold, inline code, links, lists with nested code blocks, tables, fences).
//
//   node scripts/build-docs.mjs          write site/docs.html
//   node scripts/build-docs.mjs --check  exit 1 if site/docs.html is out of date (used by npm test)
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('..', import.meta.url));
const REPO = 'https://github.com/Oxjade/Easy-pot/tree/main/';
const src = readFileSync(root + 'docs/SELF_HOSTING.md', 'utf8');

const esc = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
// GitHub's heading anchors: lowercase, drop punctuation, spaces to hyphens.
const slug = s => s.toLowerCase().replace(/[^\p{L}\p{N}\s-]/gu, '').trim().replace(/\s/g, '-');

function link(href) {
  if (/^(https?:|#|mailto:)/.test(href)) return href;
  // Repo-relative links (../deploy/protect) point at the files on GitHub from the website.
  return REPO + href.replace(/^(\.\.\/)+/, '').replace(/^\.\//, '');
}

function codeAndBold(s) {
  // Code spans first, so **bold** can wrap them; nothing inside a code span is formatted.
  const code = [];
  const marked = s.replace(/`([^`]+)`/g, (_, c) => { code.push(`<code>${esc(c)}</code>`); return `\u0001${code.length - 1}\u0001`; });
  return esc(marked)
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/(^|[^*\w])\*([^*\s][^*]*?)\*(?![*\w])/g, '$1<em>$2</em>')
    .replace(/\u0001(\d+)\u0001/g, (_, n) => code[Number(n)]);
}

function inline(s) {
  // Links first, so link text can itself contain `code` or **bold**.
  const links = [];
  const marked = s.replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (_, text, href) => {
    const url = link(href);
    const ext = /^https?:/.test(url) ? ' rel="noopener"' : '';
    links.push(`<a href="${esc(url)}"${ext}>${codeAndBold(text)}</a>`);
    return `\u0000${links.length - 1}\u0000`;
  });
  return codeAndBold(marked).replace(/\u0000(\d+)\u0000/g, (_, n) => links[Number(n)]);
}

const lines = src.split('\n');
const out = [];
const toc = [];
let i = 0;

function codeBlock(indent) {
  const lang = lines[i].trim().slice(3).trim();
  const body = [];
  i++;
  while (i < lines.length && lines[i].trim() !== '```') { body.push(lines[i].slice(indent)); i++; }
  i++; // closing fence
  return `<pre class="doc-code"${lang ? ` data-lang="${esc(lang)}"` : ''}><code>${esc(body.join('\n'))}</code></pre>`;
}

function list(ordered) {
  const items = [];
  const marker = ordered ? /^(\d+)\.\s+/ : /^-\s+/;
  while (i < lines.length && marker.test(lines[i])) {
    let html = inline(lines[i].replace(marker, ''));
    i++;
    // Continuation: indented fenced code or indented text belonging to this item.
    while (i < lines.length && /^\s{2,}\S/.test(lines[i]) && !marker.test(lines[i])) {
      const indent = lines[i].match(/^\s*/)[0].length;
      if (lines[i].trim().startsWith('```')) html += codeBlock(indent);
      else { html += ' ' + inline(lines[i].trim()); i++; }
    }
    items.push(`<li>${html}</li>`);
  }
  const tag = ordered ? 'ol' : 'ul';
  return `<${tag}>${items.join('')}</${tag}>`;
}

function table() {
  const rows = [];
  while (i < lines.length && lines[i].startsWith('|')) { rows.push(lines[i]); i++; }
  const cells = r => r.slice(1, -1).split('|').map(c => c.trim());
  const head = cells(rows[0]).map(c => `<th>${inline(c)}</th>`).join('');
  const body = rows.slice(2).map(r => `<tr>${cells(r).map(c => `<td>${inline(c)}</td>`).join('')}</tr>`).join('');
  return `<div class="doc-table"><table><thead><tr>${head}</tr></thead><tbody>${body}</tbody></table></div>`;
}

let title = '';
let intro = true; // the bullet list of contents under the title is replaced by the sidebar
while (i < lines.length) {
  const l = lines[i];
  if (!l.trim()) { i++; continue; }
  if (l.startsWith('# ')) { title = l.slice(2).trim(); i++; continue; }
  const h = /^(#{2,3})\s+(.*)$/.exec(l);
  if (h) {
    intro = false;
    const text = h[2].trim();
    const id = slug(text);
    if (h[1] === '##') toc.push({ id, text });
    out.push(`<h${h[1].length} id="${id}">${inline(text)}</h${h[1].length}>`);
    i++; continue;
  }
  if (l.trim().startsWith('```')) { out.push(codeBlock(0)); continue; }
  if (l.startsWith('|')) { out.push(table()); continue; }
  if (/^-\s+/.test(l)) {
    const html = list(false);
    if (!(intro && html.includes('href="#'))) out.push(html);
    continue;
  }
  if (/^\d+\.\s+/.test(l)) { out.push(list(true)); continue; }
  const para = [];
  while (i < lines.length && lines[i].trim() && !/^(#|```|\||-\s|\d+\.\s)/.test(lines[i].trim())) { para.push(lines[i].trim()); i++; }
  out.push(`<p>${inline(para.join(' '))}</p>`);
}

const icon = '<svg class="mark" viewBox="0 0 24 24" aria-hidden="true"><path d="M12 2.6 20.1 7.3v9.4L12 21.4 3.9 16.7V7.3z" fill="none" stroke="currentColor" stroke-width="2.2" stroke-linejoin="round"/><path d="M12 8.3 15.2 10.15v3.7L12 15.7 8.8 13.85v-3.7z" fill="currentColor"/></svg>';

const html = `<!DOCTYPE html>
<!-- Generated from docs/SELF_HOSTING.md by scripts/build-docs.mjs. Edit the Markdown, then run: npm run docs -->
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${esc(title)} | EasyPot</title>
  <meta name="description" content="Step-by-step guide to running EasyPot in front of a live site: server setup, DNS, Docker Compose, HTTPS with Caddy, locking down your app, Cloudflare, custom decoys and operations.">
  <meta name="robots" content="index, follow">
  <meta name="color-scheme" content="dark">
  <meta name="theme-color" content="#070707">
  <meta property="og:type" content="article">
  <meta property="og:site_name" content="EasyPot">
  <meta property="og:title" content="${esc(title)}">
  <meta property="og:description" content="From an empty server to EasyPot in front of your live site, step by step.">
  <meta property="og:image" content="og.png">
  <meta name="twitter:card" content="summary_large_image">
  <link rel="icon" href="favicon.svg" type="image/svg+xml">
  <link rel="apple-touch-icon" href="apple-touch-icon.png">
  <link rel="preload" href="fonts/space-grotesk.woff2" as="font" type="font/woff2" crossorigin>
  <link rel="stylesheet" href="styles.css">
  <style>
    .doc-wrap { display: grid; grid-template-columns: 220px minmax(0, 1fr); gap: 56px; padding-top: 120px; padding-bottom: 40px; }
    .doc-toc { position: sticky; top: 96px; align-self: start; font-size: 14px; }
    .doc-toc p { font-family: var(--mono); font-size: 12px; letter-spacing: .08em; text-transform: uppercase; color: var(--dim); margin-bottom: 14px; }
    .doc-toc ol { list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 10px; }
    .doc-toc a { color: var(--ash); transition: color .2s; }
    .doc-toc a:hover, .doc-toc a.on { color: var(--white); }
    .doc { max-width: 760px; min-width: 0; font-size: 16px; line-height: 1.7; color: #d6d6d6; }
    .doc h1 { font-size: clamp(38px, 5vw, 56px); font-weight: 500; letter-spacing: -.035em; line-height: 1.02; color: var(--white); margin-bottom: 20px; }
    .doc h2 { font-size: 28px; font-weight: 500; letter-spacing: -.02em; color: var(--white); margin: 64px 0 16px; padding-top: 24px; border-top: 1px solid var(--line); scroll-margin-top: 88px; }
    .doc h3 { font-size: 19px; color: var(--white); margin: 36px 0 12px; scroll-margin-top: 88px; }
    .doc p { margin: 0 0 16px; }
    .doc strong { color: var(--white); font-weight: 600; }
    .doc a { color: var(--white); text-decoration: underline; text-decoration-color: var(--line-2); text-underline-offset: 3px; }
    .doc a:hover { text-decoration-color: var(--white); }
    .doc ul, .doc ol { margin: 0 0 18px; padding-left: 22px; }
    .doc li { margin: 6px 0; }
    .doc :not(pre) > code { font-size: .86em; padding: 2px 6px; border-radius: 6px; background: rgba(255, 255, 255, .07); color: var(--white); overflow-wrap: anywhere; }
    .doc-code[data-lang="text"] { padding-right: 20px; }
    .doc-code { position: relative; margin: 14px 0 22px; padding: 18px 84px 18px 20px; background: #0b0b0b; border: 1px solid var(--line); border-radius: 12px; overflow-x: auto; }
    .doc-code code { font-size: 13px; line-height: 1.7; color: #d6d6d6; white-space: pre; tab-size: 4; }
    .doc-copy { position: absolute; top: 10px; right: 10px; height: 28px; padding: 0 10px; border-radius: 8px; border: 1px solid var(--line-2); background: #141414; color: var(--ash); font: 500 12px var(--sans); cursor: pointer; }
    .doc-copy:hover { color: var(--white); }
    .doc-table { overflow-x: auto; margin: 14px 0 22px; border: 1px solid var(--line); border-radius: 12px; }
    .doc table { width: 100%; border-collapse: collapse; font-size: 14.5px; }
    .doc th, .doc td { text-align: left; padding: 11px 14px; border-bottom: 1px solid var(--line); vertical-align: top; }
    .doc th { color: var(--white); font-weight: 500; background: rgba(255, 255, 255, .03); }
    .doc tr:last-child td { border-bottom: 0; }
    .doc-intro { color: var(--ash); font-size: 18px; }
    @media (max-width: 900px) {
      .doc-wrap { grid-template-columns: minmax(0, 1fr); gap: 0; padding-top: 100px; }
      .doc-toc { display: none; }
      .doc-code { padding-right: 20px; padding-top: 46px; }
      .doc-code[data-lang="text"] { padding-top: 18px; }
    }
  </style>
</head>
<body>
  <a class="skip" href="#guide">Skip to content</a>
  <header class="nav" id="nav">
    <div class="nav-shell">
      <a class="brand" href="./" aria-label="EasyPot home"><span class="chip-mini">${icon}</span><span>EasyPot</span></a>
      <nav class="nav-links" id="nav-links" aria-label="Main">
        <a href="./#how">How it works</a>
        <a href="docs.html" aria-current="page">Docs</a>
        <a href="./#pricing">Pricing</a>
      </nav>
      <div class="nav-actions">
        <a class="btn btn-line btn-sm" href="https://github.com/Oxjade/Easy-pot" rel="noopener"><svg class="icon" viewBox="0 0 32 32" aria-hidden="true" focusable="false"><path fill-rule="evenodd" d="M16,2a14,14,0,0,0-4.43,27.28c.7.13,1-.3,1-.67s0-1.21,0-2.38c-3.89.84-4.71-1.88-4.71-1.88A3.71,3.71,0,0,0,6.24,22.3c-1.27-.86.1-.85.1-.85A2.94,2.94,0,0,1,8.48,22.9a3,3,0,0,0,4.08,1.16,2.93,2.93,0,0,1,.88-1.87c-3.1-.36-6.37-1.56-6.37-6.92a5.4,5.4,0,0,1,1.44-3.76,5,5,0,0,1,.14-3.7s1.17-.38,3.85,1.43a13.3,13.3,0,0,1,7,0c2.67-1.81,3.84-1.43,3.84-1.43a5,5,0,0,1,.14,3.7,5.4,5.4,0,0,1,1.44,3.76c0,5.38-3.27,6.56-6.39,6.91a3.33,3.33,0,0,1,.95,2.59c0,1.87,0,3.38,0,3.84s.25.81,1,.67A14,14,0,0,0,16,2Z"/></svg><span>GitHub</span></a>
        <button class="nav-toggle" type="button" aria-expanded="false" aria-controls="nav-links" aria-label="Open menu"><span></span><span></span></button>
      </div>
    </div>
  </header>

  <div class="wrap doc-wrap">
    <aside class="doc-toc" aria-label="On this page">
      <p>On this page</p>
      <ol>${toc.map(t => `<li><a href="#${t.id}">${inline(t.text)}</a></li>`).join('')}</ol>
    </aside>
    <main class="doc" id="guide">
      <h1>${inline(title)}</h1>
      ${out.join('\n      ').replace('<p>', '<p class="doc-intro">')}
    </main>
  </div>

  <footer class="foot">
    <div class="wrap">
      <div class="foot-base"><span class="brand">${icon}<span>EasyPot</span></span><span><a href="https://github.com/Oxjade/Easy-pot/blob/main/docs/SELF_HOSTING.md" rel="noopener">Edit this guide on GitHub</a></span></div>
    </div>
  </footer>

  <script src="nav.js" defer></script>
  <script>
    // Copy buttons on code blocks, and highlight the section you're reading in the sidebar.
    document.querySelectorAll('.doc-code:not([data-lang="text"])').forEach(function (pre) {
      var b = document.createElement('button');
      b.type = 'button'; b.className = 'doc-copy'; b.textContent = 'Copy';
      b.addEventListener('click', function () {
        var text = pre.querySelector('code').textContent;
        (navigator.clipboard ? navigator.clipboard.writeText(text) : Promise.reject()).then(
          function () { b.textContent = 'Copied'; setTimeout(function () { b.textContent = 'Copy'; }, 1500); },
          function () { b.textContent = 'Select and copy'; });
      });
      pre.appendChild(b);
    });
    var links = Array.prototype.slice.call(document.querySelectorAll('.doc-toc a'));
    if ('IntersectionObserver' in window && links.length) {
      var io = new IntersectionObserver(function (entries) {
        entries.forEach(function (e) {
          if (!e.isIntersecting) return;
          links.forEach(function (a) { a.classList.toggle('on', a.getAttribute('href') === '#' + e.target.id); });
        });
      }, { rootMargin: '-90px 0px -70% 0px' });
      document.querySelectorAll('.doc h2[id]').forEach(function (h) { io.observe(h); });
    }
  </script>
</body>
</html>
`;

const target = root + 'site/docs.html';
if (process.argv.includes('--check')) {
  let current = '';
  try { current = readFileSync(target, 'utf8'); } catch { /* missing */ }
  if (current !== html) { console.error('site/docs.html is out of date: run `npm run docs`'); process.exit(1); }
  console.log('site/docs.html is up to date');
} else {
  writeFileSync(target, html);
  console.log(`wrote site/docs.html (${toc.length} sections)`);
}
