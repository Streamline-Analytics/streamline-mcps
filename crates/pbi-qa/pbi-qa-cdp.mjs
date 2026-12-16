#!/usr/bin/env node
// pbi-qa-cdp.mjs — Zero-dependency Power BI Desktop canvas QA over raw WebView2 CDP.
// Uses Node 22/24 built-in `fetch` + `WebSocket` ONLY (no playwright-core, no npm, no NODE_PATH).
// Works standalone on Windows (`node pbi-qa-cdp.mjs pages`) OR as stdio MCP (`node pbi-qa-cdp.mjs mcp`).
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import readline from 'node:readline';

const MAX_LINE_BYTES = 16 * 1024 * 1024;
const MAX_SCREENSHOT_B64 = 14 * 1024 * 1024;
const PNG_MAGIC = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
let shotSeq = 1;

function parsePort(raw, fallback = 9222) {
  const n = Number(raw ?? fallback);
  if (!Number.isInteger(n) || n < 1 || n > 65535) {
    throw new Error(`Invalid CDP port: ${raw}`);
  }
  return n;
}

const DEFAULT_PORT = parsePort(process.env.PBI_CDP_PORT || 9222);
const ALLOW_EVAL_MCP = process.env.PBI_QA_ALLOW_EVAL === '1' || process.env.PBI_QA_ALLOW_EVAL === 'true';

function validateCdpWsUrl(rawWs, port) {
  let u;
  try { u = new URL(rawWs); } catch { throw new Error(`Invalid webSocketDebuggerUrl: ${rawWs}`); }
  if (u.protocol !== 'ws:') throw new Error('CDP WebSocket must use ws:');
  if (u.hostname !== '127.0.0.1' && u.hostname !== 'localhost') throw new Error(`Non-loopback CDP host: ${u.hostname}`);
  if (Number(u.port) !== port) throw new Error(`CDP port mismatch: ${u.port} != ${port}`);
  if (!/^\/devtools\/page\/[A-Za-z0-9_-]+$/.test(u.pathname)) throw new Error(`Unexpected CDP path: ${u.pathname}`);
  return `ws://127.0.0.1:${port}${u.pathname}`;
}

function safeWritePng(requestedPath, b64) {
  if (typeof b64 !== 'string' || b64.length > MAX_SCREENSHOT_B64) {
    throw new Error('Screenshot exceeds 10.5 MiB cap');
  }
  const buf = Buffer.from(b64, 'base64');
  if (buf.length < 8 || !buf.subarray(0, 8).equals(PNG_MAGIC)) {
    throw new Error('Captured payload is not a valid PNG');
  }
  const baseDir = process.env.PBI_QA_OUTPUT_DIR
    ? path.resolve(process.env.PBI_QA_OUTPUT_DIR)
    : path.join(os.tmpdir(), 'pbi-qa');
  fs.mkdirSync(baseDir, { recursive: true, mode: 0o700 });
  const realBase = fs.realpathSync(baseDir);

  let outPath;
  if (requestedPath && String(requestedPath).trim()) {
    const clean = String(requestedPath).trim();
    const baseName = path.basename(clean);
    if (clean !== baseName || !baseName.toLowerCase().endsWith('.png') || baseName.includes('..')) {
      throw new Error(`output_path must be a simple .png filename (saved inside ${realBase})`);
    }
    outPath = path.join(realBase, baseName);
  } else {
    const ts = new Date().toISOString().replace(/[:.]/g, '-');
    outPath = path.join(realBase, `pbi-qa-${ts}-${process.pid}-${shotSeq++}.png`);
  }
  // 'wx' fails if file or symlink already exists
  fs.writeFileSync(outPath, buf, { flag: 'wx', mode: 0o600 });
  return { saved: outPath, bytes: buf.length };
}

class CdpSession {
  constructor(ws, title = '') {
    this.ws = ws;
    this.title = title;
    this.nextId = 1;
    this.pending = new Map();
    const failAll = (reason) => {
      for (const { reject, timer } of this.pending.values()) {
        clearTimeout(timer);
        reject(new Error(reason));
      }
      this.pending.clear();
    };
    ws.addEventListener('message', (ev) => {
      let msg;
      try { msg = JSON.parse(String(ev.data)); } catch { return; }
      if (msg.id != null && this.pending.has(msg.id)) {
        const { resolve, reject, timer } = this.pending.get(msg.id);
        clearTimeout(timer);
        this.pending.delete(msg.id);
        if (msg.error) reject(new Error(`CDP error: ${JSON.stringify(msg.error)}`));
        else resolve(msg.result ?? null);
      }
    });
    ws.addEventListener('close', () => failAll('CDP WebSocket closed'));
    ws.addEventListener('error', (e) => failAll(`CDP WebSocket error: ${e?.message || 'unknown'}`));
  }

  static async connect(port = DEFAULT_PORT) {
    const res = await fetch(`http://127.0.0.1:${port}/json`, {
      redirect: 'error',
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new Error(`CDP /json HTTP ${res.status}`);
    const targets = await res.json();
    const target = targets.find((t) => t.type === 'page' && String(t.url || '').includes('reportView'));
    if (!target?.webSocketDebuggerUrl) {
      throw new Error(`No reportView target on 127.0.0.1:${port} (is a PBIP/PBIX open in Power BI Desktop?)`);
    }
    const wsUrl = validateCdpWsUrl(target.webSocketDebuggerUrl, port);
    const ws = new WebSocket(wsUrl);
    await new Promise((resolve, reject) => {
      const t = setTimeout(() => {
        try { ws.close(); } catch {}
        reject(new Error('CDP WebSocket connect timeout'));
      }, 10000);
      ws.addEventListener('open', () => { clearTimeout(t); resolve(); }, { once: true });
      ws.addEventListener('error', (e) => {
        clearTimeout(t);
        try { ws.close(); } catch {}
        reject(new Error(`CDP WS error: ${e?.message || 'connect failed'}`));
      }, { once: true });
    });
    return new CdpSession(ws, String(target.title || ''));
  }

  send(method, params = {}, timeoutMs = 30000) {
    if (this.ws.readyState !== WebSocket.OPEN) {
      return Promise.reject(new Error(`CDP WebSocket not open for ${method}`));
    }
    const id = this.nextId++;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.pending.delete(id);
        reject(new Error(`CDP ${method} timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      try {
        this.ws.send(JSON.stringify({ id, method, params }));
      } catch (err) {
        clearTimeout(timer);
        this.pending.delete(id);
        reject(err);
      }
    });
  }

  async eval(expression) {
    const r = await this.send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    if (r?.exceptionDetails) {
      throw new Error(r.exceptionDetails.exception?.description || r.exceptionDetails.text || 'JS error');
    }
    return r?.result?.value;
  }

  async mouseClick(x, y, ctrl = false) {
    const modifiers = ctrl ? 2 : 0;
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y, modifiers });
    await this.send('Input.dispatchMouseEvent', { type: 'mousePressed', x, y, button: 'left', clickCount: 1, modifiers });
    await this.send('Input.dispatchMouseEvent', { type: 'mouseReleased', x, y, button: 'left', clickCount: 1, modifiers });
  }

  async mouseMove(x, y) {
    await this.send('Input.dispatchMouseEvent', { type: 'mouseMoved', x, y });
  }

  async selectAllAndType(text) {
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'a', code: 'KeyA', modifiers: 2, windowsVirtualKeyCode: 65 });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'a', code: 'KeyA', modifiers: 2, windowsVirtualKeyCode: 65 });
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Backspace', code: 'Backspace', windowsVirtualKeyCode: 8 });
    await this.send('Input.insertText', { text });
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Enter', code: 'Enter', windowsVirtualKeyCode: 13 });
  }

  async pressEscape() {
    await this.send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
    await this.send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
  }

  close() { try { this.ws.close(); } catch {} }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

const TAB_NAME_FN = `const tabName = (e) => { const lbl = e.querySelector('pbi-text-label, .textLabel, .itemName, .sectionTitle, [data-testid="page-tab-title"]'); if (lbl) return (lbl.textContent || '').trim(); const clone = e.cloneNode(true); clone.querySelectorAll('[data-testid="section-delete-icon"],.sectionDeleteIcon,[aria-hidden="true"],button,[role="button"],.deleteButton,.closeButton').forEach(b => b.remove()); return (clone.textContent || '').trim(); };`;
const JS_PAGES = `(() => { ${TAB_NAME_FN} return [...document.querySelectorAll('.carouselScrollPane [role="tab"]')].map(e => ({ name: tabName(e), active: e.getAttribute('aria-selected') === 'true' })).filter(t => t.name); })()`;
const JS_ACTIVE = `(() => { ${TAB_NAME_FN} const a = [...document.querySelectorAll('.carouselScrollPane [role="tab"]')].find(e => e.getAttribute('aria-selected') === 'true'); return a ? tabName(a) : ''; })()`;
const JS_CARDS = `(() => { const out = new Set(); document.querySelectorAll('.visualContainer').forEach(el => { const t = (el.innerText || '').trim().replace(/\\s+/g, ' '); if (t) out.add(t.slice(0, 240)); }); return [...out]; })()`;
const JS_VISUALS = `(() => [...document.querySelectorAll('.visualContainer')].map(e => { const r = e.getBoundingClientRect(); return { aria: (e.getAttribute('aria-label') || '').slice(0, 80), x: Math.round(r.x), y: Math.round(r.y), w: Math.round(r.width), h: Math.round(r.height) }; }).filter(v => v.w > 3 && v.h > 3))()`;
const JS_ERRORS = `(() => { const bad = []; document.querySelectorAll('.visualContainer').forEach(el => { const err = el.querySelector('.errorContainer,.visualError,.cardError,.warningIcon,[class*="error" i]:not([class*="errorbar" i])'); const txt = el.textContent || ''; if (err || /can.?t display this visual|couldn.?t (load|retrieve) the data|something went wrong|visual has exceeded the available resources|out of memory|Resource Governing/i.test(txt)) bad.push(((el.getAttribute('aria-label') || '').slice(0, 80)) || '(unlabelled)'); }); return bad; })()`;
const JS_UNTITLED = `(() => { const t = document.body?.innerText || ''; return t.includes('Untitled - Power BI Desktop') || t.includes('Import data from SQL Server') || t.includes('Paste data into a blank table'); })()`;
const JS_SLICERS = `(() => [...document.querySelectorAll('.visualContainer')].filter(e => /slicer/i.test(e.className) || e.querySelector('.slicer, [class*="slicer" i]')).map(e => { const sel = [...e.querySelectorAll('.slicerItemContainer[aria-checked="true"],[role="option"][aria-selected="true"],[aria-pressed="true"]')].map(x => (x.getAttribute('aria-label') || x.textContent || '').trim()); return { title: (e.getAttribute('aria-label') || '').slice(0, 60), shown: (e.innerText || '').replace(/\\s+/g, ' ').slice(0, 80), selected: sel }; }))()`;

const jsGoto = (name) => `((n) => { ${TAB_NAME_FN} const t = [...document.querySelectorAll('.carouselScrollPane [role="tab"]')].find(e => tabName(e) === n); if (!t) return false; t.scrollIntoView({ block: 'nearest', inline: 'center' }); t.click(); return true; })(${JSON.stringify(name)})`;
const jsMatrix = (hint) => `((hint) => { const NOISE = /^(Scroll (up|down|left|right)|Additional Conditional Formatting)$/; const buildGrid = (v) => { const cells = []; for (const e of v.querySelectorAll('*')) { if (e.children.length !== 0 || e.closest('svg')) continue; const txt = (e.textContent || '').trim(); if (!txt || NOISE.test(txt)) continue; const r = e.getBoundingClientRect(); if (r.width <= 0 || r.height <= 0) continue; cells.push({ t: txt, x: Math.round(r.x), y: Math.round(r.y) }); } cells.sort((a, b) => a.y - b.y || a.x - b.x); const rows = []; let cur = null, lastY = -9999; for (const c of cells) { if (Math.abs(c.y - lastY) > 8) { cur = []; rows.push(cur); lastY = c.y; } cur.push(c); } const grid = rows.map(r => { const seen = new Set(); return r.sort((a, b) => a.x - b.x).filter(c => { const k = c.x + ':' + c.t; if (seen.has(k)) return false; seen.add(k); return true; }).map(c => c.t); }); const cols = grid.reduce((m, r) => Math.max(m, r.length), 0); return { grid, cols }; }; let pool = [...document.querySelectorAll('.visualContainer')].filter(v => v.getBoundingClientRect().width > 40); if (hint) pool = pool.filter(v => (v.getAttribute('aria-label') || '').toLowerCase().includes(hint.toLowerCase())); const tables = pool.filter(v => v.querySelector('[role="grid"],[role="treegrid"],.tableEx,.pivotTable')); const candidates = tables.length ? tables : pool; const scored = candidates.map(v => ({ v, ...buildGrid(v) })).filter(o => o.grid.length > 1).sort((a, b) => (b.cols - a.cols) || (b.grid.length - a.grid.length)); const pick = scored[0]; if (!pick || pick.cols < 2) return { found: false, note: 'No multi-column table/matrix found' }; return { found: true, title: (pick.v.getAttribute('aria-label') || '').slice(0, 80), columns: pick.cols, rowCount: pick.grid.length, rows: pick.grid }; })(${JSON.stringify(hint || '')})`;
const jsFindText = (text, exact, slicerOnly) => {
  const scope = slicerOnly
    ? `[...document.querySelectorAll('.visualContainer')].filter(e => /slicer/i.test(e.className) || e.querySelector('.slicer,[class*="slicer" i]')).flatMap(c => [...c.querySelectorAll('.slicerItemContainer,[role="option"],[role="row"],[role="gridcell"],span,div')])`
    : `[...document.querySelectorAll('[role="row"],[role="gridcell"],[role="button"],.slicerItemContainer,button,span,div,a')]`;
  return `((t, exact) => { const match = (s) => s && (exact ? s.trim() === t : s.includes(t)); const pool = ${scope}; const el = pool.find(e => { if (e.children.length > 2) return false; const r = e.getBoundingClientRect(); if (r.width <= 0 || r.height <= 0) return false; return match(e.getAttribute('aria-label') || '') || match(e.textContent || ''); }); if (!el) return null; el.scrollIntoView({ block: 'nearest', inline: 'nearest' }); const r = el.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })(${JSON.stringify(text)}, ${Boolean(exact)})`;
};

async function gotoPage(cdp, name) {
  const ok = await cdp.eval(jsGoto(name));
  if (ok) await sleep(900);
  return Boolean(ok);
}

async function clickText(cdp, text, exact = true, ctrl = false, slicerOnly = false) {
  const pt = await cdp.eval(jsFindText(text, exact, slicerOnly));
  if (!pt) return false;
  await cdp.mouseClick(pt.x, pt.y, ctrl);
  await sleep(700);
  return true;
}

const DEFAULT_TASK_NAME = process.env.PBI_QA_TASK_NAME || 'PBIQA-Launch';

function validatePbipPath(raw, allowRemoteDriveLetter = false) {
  const p = String(raw || '').trim();
  if (!p) return '';
  if (/[\r\n"`$|;&<>]/.test(p)) throw new Error(`Invalid characters in PBIP/PBIX path: ${p}`);
  if (!/\.(pbip|pbix)$/i.test(p)) throw new Error('Path must end with .pbip or .pbix');
  if (fs.existsSync(p)) return p;
  // Per-session mapped network drives (e.g. VM shared folders) exist in interactive Session 1
  // even when not mounted inside a non-interactive SSH logon session.
  if (allowRemoteDriveLetter && /^[A-Za-z]:\\/.test(p)) return p;
  throw new Error(`File not found: ${p}`);
}

function closeDesktop() {
  try {
    execFileSync('taskkill.exe', ['/F', '/IM', 'PBIDesktop.exe', '/T'], { stdio: 'ignore', timeout: 15000 });
    return true;
  } catch {
    return false;
  }
}

async function waitForPortClosed(port, maxMs = 15000) {
  const end = Date.now() + maxMs;
  while (Date.now() < end) {
    try {
      await fetch(`http://127.0.0.1:${port}/json/version`, { signal: AbortSignal.timeout(1000) });
      await sleep(500);
    } catch {
      return true;
    }
  }
  return false;
}

async function reopenDesktop(pbipRaw, port, timeoutSecs = 120) {
  // Check if interactive scheduled task exists (required for Store app over SSH)
  let usedTask = false;
  try {
    execFileSync('schtasks.exe', ['/query', '/tn', DEFAULT_TASK_NAME], { stdio: 'ignore', timeout: 5000 });
    usedTask = true;
  } catch {}

  const pbip = validatePbipPath(pbipRaw, usedTask);
  const closed = closeDesktop();
  await waitForPortClosed(port, 15000);
  await sleep(1000);

  if (usedTask) {
    const psParts = [
      '$s = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries',
    ];
    if (pbip) {
      // Pass path and task name via env vars so PowerShell never interpolates untrusted text
      psParts.push(
        '$t = Get-ScheduledTask -TaskName $env:PBI_QA_TASK_NAME -ErrorAction Stop',
        '$exe = $t.Actions[0].Execute',
        '$act = New-ScheduledTaskAction -Execute $exe -Argument (\'"\' + $env:PBI_QA_PBIP_PATH + \'"\')',
        'Set-ScheduledTask -TaskName $env:PBI_QA_TASK_NAME -Action $act -Settings $s | Out-Null',
      );
    } else {
      psParts.push('Set-ScheduledTask -TaskName $env:PBI_QA_TASK_NAME -Settings $s | Out-Null');
    }
    execFileSync('powershell.exe', ['-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', psParts.join('; ')], {
      env: { ...process.env, PBI_QA_PBIP_PATH: pbip, PBI_QA_TASK_NAME: DEFAULT_TASK_NAME },
      stdio: 'pipe',
      timeout: 15000,
    });
    execFileSync('schtasks.exe', ['/run', '/tn', DEFAULT_TASK_NAME], { stdio: 'pipe', timeout: 10000 });
  } else {
    if (!pbip) throw new Error(`target (.pbip/.pbix path) is required when ${DEFAULT_TASK_NAME} task is not configured`);
    const candidates = [
      path.join(process.env.ProgramFiles || 'C:\\Program Files', 'Microsoft Power BI Desktop', 'bin', 'PBIDesktop.exe'),
      path.join(process.env['ProgramFiles(x86)'] || 'C:\\Program Files (x86)', 'Microsoft Power BI Desktop', 'bin', 'PBIDesktop.exe'),
      path.join(process.env.LOCALAPPDATA || '', 'Microsoft', 'WindowsApps', 'PBIDesktopStore.exe'),
    ];
    const exe = candidates.find((c) => c && fs.existsSync(c));
    if (!exe) throw new Error('PBIDesktop.exe not found');
    const flag = `--remote-debugging-port=${port}`;
    const existing = process.env.WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS || '';
    const merged = existing.includes(flag) ? existing : (existing ? `${existing} ${flag}` : flag);
    const { spawn } = await import('node:child_process');
    const child = spawn(exe, [pbip], {
      detached: true,
      stdio: 'ignore',
      env: { ...process.env, WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS: merged },
    });
    child.unref();
  }

  // Wait for CDP port + reportView target
  const maxMs = Math.min(Math.max(Number(timeoutSecs || 120), 15), 300) * 1000;
  const startMs = Date.now();
  const deadline = startMs + maxMs;
  let cdpUp = false;
  while (Date.now() < deadline) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/json`, { signal: AbortSignal.timeout(2000) });
      if (res.ok) {
        const targets = await res.json();
        if (targets.some((t) => t.type === 'page' && String(t.url || '').includes('reportView'))) {
          cdpUp = true;
          break;
        }
      }
    } catch {}
    await sleep(1500);
  }
  if (!cdpUp) {
    return { reopened: true, closedPrevious: closed, usedTask, ready: false, note: `Desktop launched, but CDP port ${port} did not come up within ${Math.round(maxMs / 1000)}s` };
  }

  const remainingSecs = Math.max(10, Math.round((deadline - Date.now()) / 1000));
  const waitRes = await executeQa({ operation: 'wait_pages', timeout_secs: remainingSecs }, port, false);
  return { reopened: true, closedPrevious: closed, usedTask, pbip: pbip || `(last ${DEFAULT_TASK_NAME} file)`, ...waitRes };
}

async function executeQa(args, port = DEFAULT_PORT, allowEval = false) {
  const op = String(args?.operation || '').replace(/-/g, '_');
  const target = String(args?.target || '');
  const ctrl = Boolean(args?.ctrl);
  if (op === 'eval' && !allowEval) {
    throw new Error("operation 'eval' is disabled in MCP mode (set PBI_QA_ALLOW_EVAL=1 to opt in)");
  }
  if (op === 'close') {
    const closed = closeDesktop();
    await waitForPortClosed(port, 10000);
    return { closed };
  }
  if (op === 'reopen') {
    return await reopenDesktop(target, port, args?.timeout_secs || 120);
  }

  const cdp = await CdpSession.connect(port);
  try {
    switch (op) {
      case 'pages': return await cdp.eval(JS_PAGES);
      case 'status': {
        const active = await cdp.eval(JS_ACTIVE);
        const untitled = Boolean(await cdp.eval(JS_UNTITLED));
        if (untitled) {
          return {
            active,
            targetTitle: cdp.title,
            blocked: 'waiting_for_dialog',
            note: "Power BI Desktop is on the Untitled start screen — check the VM and click OK on the 'Potential security risk' dialog if prompted.",
          };
        }
        return { active, targetTitle: cdp.title };
      }
      case 'wait_pages': {
        const startMs = Date.now();
        const deadline = startMs + Math.min(Math.max(Number(args?.timeout_secs || 60), 5), 300) * 1000;
        let untitledStreak = 0;
        while (Date.now() < deadline) {
          const untitled = Boolean(await cdp.eval(JS_UNTITLED));
          if (!untitled) {
            const pages = await cdp.eval(JS_PAGES);
            if (Array.isArray(pages) && pages.length) return { ready: true, count: pages.length, pages };
            untitledStreak = 0;
          } else {
            untitledStreak += 1;
            if (untitledStreak >= 3 && Date.now() - startMs >= 6000) {
              return {
                ready: false,
                count: 0,
                blocked: 'waiting_for_dialog',
                note: "Power BI Desktop is still on the Untitled start screen — likely waiting for you to click OK on the 'Potential security risk' dialog.",
              };
            }
          }
          await sleep(1200);
        }
        return { ready: false, count: 0, note: 'Timed out waiting for pages to render' };
      }
      case 'goto': {
        if (!target.trim()) throw new Error('target (page name) required');
        const switched = await gotoPage(cdp, target);
        return { switched, active: await cdp.eval(JS_ACTIVE) };
      }
      case 'scan_errors': return { page: await cdp.eval(JS_ACTIVE), broken: await cdp.eval(JS_ERRORS) };
      case 'cards': case 'read': {
        const all = await cdp.eval(JS_CARDS);
        if (!target.trim()) return all;
        const needle = target.toLowerCase();
        return all.filter((c) => c.toLowerCase().includes(needle));
      }
      case 'visuals': return await cdp.eval(JS_VISUALS);
      case 'matrix': case 'table': return await cdp.eval(jsMatrix(target));
      case 'slicers': return await cdp.eval(JS_SLICERS);
      case 'digest': {
        const [page, visuals, broken, values] = await Promise.all([
          cdp.eval(JS_ACTIVE), cdp.eval(JS_VISUALS), cdp.eval(JS_ERRORS), cdp.eval(JS_CARDS),
        ]);
        return { page, visualCount: visuals.length, broken, values };
      }
      case 'sweep': {
        const pages = await cdp.eval(JS_PAGES);
        const start = pages.find((p) => p.active)?.name;
        const report = [];
        let totalBroken = 0;
        let allSwitched = true;
        for (const pg of pages) {
          const switched = await gotoPage(cdp, pg.name);
          if (!switched) {
            allSwitched = false;
            totalBroken += 1;
            report.push({ page: pg.name, switched: false, visuals: 0, broken: ['Failed to switch to page tab'] });
            continue;
          }
          const broken = await cdp.eval(JS_ERRORS);
          const visuals = await cdp.eval(JS_VISUALS);
          totalBroken += broken.length;
          report.push({ page: pg.name, switched: true, visuals: visuals.length, broken });
        }
        if (start) await gotoPage(cdp, start);
        return { pageCount: report.length, totalBroken, pass: report.length > 0 && allSwitched && totalBroken === 0, pages: report };
      }
      case 'set_slicer': {
        if (!target.trim()) throw new Error('target required');
        if (await clickText(cdp, target, true, ctrl, true)) return { ok: true, selected: target };
        const dds = await cdp.eval(`(() => { const out = []; for (const vc of document.querySelectorAll('.visualContainer')) { if (!/slicer/i.test(vc.className) && !vc.querySelector('.slicer,[class*="slicer" i]')) continue; const d = vc.querySelector('[aria-expanded="false"],.slicer-dropdown-menu'); if (!d) continue; const r = d.getBoundingClientRect(); if (r.width > 0 && r.height > 0) out.push({ x: r.x + r.width / 2, y: r.y + r.height / 2 }); } return out; })()`);
        for (const dd of dds || []) {
          await cdp.mouseClick(dd.x, dd.y, false);
          await sleep(500);
          if (await clickText(cdp, target, true, ctrl, false)) return { ok: true, selected: target };
        }
        const inp = await cdp.eval(`(() => { for (const vc of document.querySelectorAll('.visualContainer')) { if (!/slicer/i.test(vc.className) && !vc.querySelector('.slicer,[class*="slicer" i]')) continue; const i = vc.querySelector('.searchInput input, input[type="text"], input[aria-label*="Search" i]'); if (!i) continue; const r = i.getBoundingClientRect(); if (r.width > 0 && r.height > 0) return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; } return null; })()`);
        if (inp) {
          await cdp.mouseClick(inp.x, inp.y, false);
          await cdp.selectAllAndType(target);
          await sleep(600);
          const selected = await clickText(cdp, target, false, ctrl, true);
          return { ok: true, typed: target, selected };
        }
        return { ok: false, note: `No matching slicer item for ${JSON.stringify(target)}` };
      }
      case 'fire_bookmark': {
        if (!target.trim()) throw new Error('target required');
        const fired = await clickText(cdp, target, true, true, false);
        if (fired) await sleep(900);
        return { fired, target };
      }
      case 'click': {
        if (!target.trim()) throw new Error('target required');
        return { clicked: await clickText(cdp, target, false, ctrl, false), target };
      }
      case 'cross_filter': {
        if (!target.trim()) throw new Error('target required');
        const fp = `(() => ({ cards: [...document.querySelectorAll('.visualContainer')].map(e => (e.innerText || '').replace(/\\s+/g, ' ')).join('|'), hi: document.querySelectorAll('.highlight,[class*="highlight"]').length }))()`;
        const before = await cdp.eval(fp);
        const pt = await cdp.eval(`((lab) => { const pool = [...document.querySelectorAll('svg [aria-label]'), ...document.querySelectorAll('[aria-label]')]; const el = pool.find(e => { if (!(e.getAttribute('aria-label') || '').includes(lab)) return false; if (!/column|bar|point|slice|arc|dot|series|rect|path|circle/i.test((e.getAttribute('class') || '') + ' ' + e.tagName)) return false; const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }); if (!el) return null; el.scrollIntoView({ block: 'nearest', inline: 'nearest' }); const r = el.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })(${JSON.stringify(target)})`);
        if (!pt) return { fired: false, note: `No visible data element matched ${JSON.stringify(target)}` };
        await cdp.mouseClick(pt.x, pt.y, false);
        await sleep(800);
        const after = await cdp.eval(fp);
        return { fired: after.hi !== before.hi || after.cards !== before.cards, highlightsBefore: before.hi, highlightsAfter: after.hi, valueChanged: after.cards !== before.cards };
      }
      case 'hover': {
        if (!target.trim()) throw new Error('target required');
        const pt = await cdp.eval(`((lab) => { const pool = [...document.querySelectorAll('svg [aria-label]'), ...document.querySelectorAll('[aria-label]')]; const el = pool.find(e => { if (!(e.getAttribute('aria-label') || '').includes(lab)) return false; const r = e.getBoundingClientRect(); return r.width > 0 && r.height > 0; }); if (!el) return null; el.scrollIntoView({ block: 'nearest', inline: 'nearest' }); const r = el.getBoundingClientRect(); return { x: r.x + r.width / 2, y: r.y + r.height / 2 }; })(${JSON.stringify(target)})`);
        if (!pt) return { ok: false, note: 'No visible element matched' };
        await cdp.mouseMove(pt.x, pt.y);
        await sleep(600);
        const tooltip = await cdp.eval(`(() => { const tips = [...document.querySelectorAll('.tooltip-container,[class*="tooltip" i]')]; const vis = tips.find(t => { const r = t.getBoundingClientRect(); return r.width > 0 && r.height > 0 && (t.innerText || '').trim(); }); return vis ? (vis.innerText || '').replace(/\\s+/g, ' ').trim() : ''; })()`);
        return { ok: Boolean(tooltip), tooltip };
      }
      case 'deselect': {
        const pages = await cdp.eval(JS_PAGES);
        const cur = pages.find((p) => p.active)?.name;
        const other = pages.find((p) => p.name !== cur)?.name;
        if (cur && other) {
          const s1 = await gotoPage(cdp, other);
          const s2 = await gotoPage(cdp, cur);
          return { ok: s1 && s2, method: 'page-bounce' };
        }
        await cdp.pressEscape();
        return { ok: true, method: 'escape' };
      }
      case 'screenshot': {
        const r = await cdp.send('Page.captureScreenshot', { format: 'png' });
        if (!r?.data || r.data.length > MAX_SCREENSHOT_B64) throw new Error('Screenshot missing or exceeds 10.5 MiB cap');
        const active = await cdp.eval(JS_ACTIVE);
        if (args?.return_base64) return { page: active, png_base64: r.data };
        const { saved, bytes } = safeWritePng(args?.output_path, r.data);
        return { saved, bytes, page: active };
      }
      case 'eval': {
        if (!target.trim()) throw new Error('target JS expression required');
        return { result: await cdp.eval(target) };
      }
      default: throw new Error(`Unknown operation: ${op}`);
    }
  } finally {
    cdp.close();
  }
}

const MCP_TOOLS = [{
  name: 'canvas_qa',
  description: 'QA a live Power BI Desktop report canvas directly over WebView2 CDP (zero Playwright).',
  inputSchema: {
    type: 'object',
    properties: {
      operation: {
        type: 'string',
        enum: [
          'pages', 'status', 'wait_pages', 'goto', 'sweep', 'scan_errors', 'digest',
          'cards', 'visuals', 'matrix', 'slicers', 'set_slicer',
          'fire_bookmark', 'cross_filter', 'hover', 'click', 'deselect', 'screenshot',
          'close', 'reopen',
          ...(ALLOW_EVAL_MCP ? ['eval'] : []),
        ],
      },
      target: { type: 'string' },
      ctrl: { type: 'boolean' },
      output_path: { type: 'string' },
      return_base64: { type: 'boolean' },
      timeout_secs: { type: 'integer' },
    },
    required: ['operation'],
  },
}];

const cmd = process.argv[2];
if (cmd === 'mcp') {
  process.stdout.on('error', () => process.exit(0));
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  // Serialized async loop — prevents concurrent/out-of-order UI calls and unhandled rejections
  for await (const rawLine of rl) {
    if (Buffer.byteLength(rawLine, 'utf8') > MAX_LINE_BYTES) continue;
    const trimmed = rawLine.replace(/^\uFEFF/, '').trim();
    if (!trimmed.startsWith('{')) continue;
    let req;
    try { req = JSON.parse(trimmed); } catch { continue; }
    if (req.id == null) continue;
    let resp;
    try {
      if (req.method === 'initialize') {
        resp = { jsonrpc: '2.0', id: req.id, result: { protocolVersion: req.params?.protocolVersion || '2024-11-05', capabilities: { tools: {} }, serverInfo: { name: 'pbi-qa-cdp', version: '0.1.0' } } };
      } else if (req.method === 'ping') {
        resp = { jsonrpc: '2.0', id: req.id, result: {} };
      } else if (req.method === 'tools/list') {
        resp = { jsonrpc: '2.0', id: req.id, result: { tools: MCP_TOOLS } };
      } else if (req.method === 'resources/list') {
        resp = { jsonrpc: '2.0', id: req.id, result: { resources: [] } };
      } else if (req.method === 'prompts/list') {
        resp = { jsonrpc: '2.0', id: req.id, result: { prompts: [] } };
      } else if (req.method === 'tools/call') {
        const out = await executeQa(req.params?.arguments || {}, DEFAULT_PORT, ALLOW_EVAL_MCP);
        resp = { jsonrpc: '2.0', id: req.id, result: { content: [{ type: 'text', text: JSON.stringify(out) }], isError: false } };
      } else {
        resp = { jsonrpc: '2.0', id: req.id, error: { code: -32601, message: `Method not found: ${req.method}` } };
      }
    } catch (e) {
      resp = { jsonrpc: '2.0', id: req.id, result: { content: [{ type: 'text', text: String(e?.message || e) }], isError: true } };
    }
    try {
      process.stdout.write(JSON.stringify(resp) + '\n');
    } catch {
      break;
    }
  }
} else {
  let port = DEFAULT_PORT;
  let target = '';
  let outputPath = '';
  let returnBase64 = false;
  let ctrl = false;
  let timeoutSecs = 60;
  const argv = process.argv.slice(3);
  for (let i = 0; i < argv.length; i++) {
    if (argv[i] === '--port') { if (i + 1 >= argv.length) throw new Error('--port requires value'); port = parsePort(argv[++i]); }
    else if (argv[i] === '--out') { if (i + 1 >= argv.length) throw new Error('--out requires value'); outputPath = argv[++i]; }
    else if (argv[i] === '--timeout') { if (i + 1 >= argv.length) throw new Error('--timeout requires value'); timeoutSecs = Number(argv[++i]); }
    else if (argv[i] === '--base64') returnBase64 = true;
    else if (argv[i] === '--ctrl') ctrl = true;
    else if (cmd === 'screenshot' && !outputPath) outputPath = argv[i];
    else if (!target) target = argv[i];
  }
  const out = await executeQa({ operation: cmd || 'pages', target, output_path: outputPath || undefined, return_base64: returnBase64, ctrl, timeout_secs: timeoutSecs }, port, true);
  console.log(JSON.stringify(out, null, 2));
}
