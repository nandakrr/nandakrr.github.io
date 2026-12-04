import { field, scanItems, toHarEntry, utf8Bytes, HarPartBuilder } from './core.mjs';

const $ = id => document.getElementById(id);
const ui = {
  file: $('file'), fileInfo: $('file-info'), inventory: $('inventory'), convert: $('convert'),
  folder: $('folder'), folderInfo: $('folder-info'), hosts: $('hosts'), branches: $('branches'),
  pathPrefixes: $('path-prefixes'), offset: $('offset'), prefix: $('prefix'), limit: $('limit'),
  progress: $('progress'), progressText: $('progress-text'), summary: $('summary'),
  pending: $('pending'), pendingInfo: $('pending-info'), pendingLink: $('pending-link'),
  errors: $('errors'), modeInfo: $('mode-info'),
};

let directoryHandle = null;
let hostCounts = new Map();
let branchCounts = new Map();
let busy = false;

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes} B`;
  return `${(bytes / 1048576).toFixed(1)} MiB`;
}

function localOffset() {
  const minutes = -new Date().getTimezoneOffset();
  return `${minutes < 0 ? '-' : '+'}${String(Math.floor(Math.abs(minutes) / 60)).padStart(2, '0')}:${String(Math.abs(minutes) % 60).padStart(2, '0')}`;
}
ui.offset.value = localOffset();

function setBusy(value) {
  busy = value;
  for (const element of [ui.file, ui.inventory, ui.convert, ui.folder]) element.disabled = value;
}

function setStatus(message, kind = '') {
  ui.summary.textContent = message;
  ui.summary.dataset.kind = kind;
}

function progress(bytes, total, items, stage) {
  const percent = total ? Math.min(100, Math.round(bytes * 100 / total)) : 0;
  ui.progress.value = percent;
  ui.progressText.textContent = `${stage}: ${percent}% · ${items.toLocaleString()} items read`;
}

function showError(message) {
  const li = document.createElement('li');
  li.textContent = message;
  ui.errors.append(li);
}

function chosenHosts() {
  return new Set([...ui.hosts.querySelectorAll('input[type="checkbox"]:checked')].map(input => input.value));
}

function showHosts() {
  ui.hosts.replaceChildren();
  const sorted = [...hostCounts].sort((a, b) => b[1] - a[1]);
  for (const [name, count] of sorted) {
    const label = document.createElement('label');
    label.className = 'host-row';
    const check = document.createElement('input');
    check.type = 'checkbox';
    check.value = name;
    check.addEventListener('change', showBranches);
    const nameSpan = document.createElement('span');
    nameSpan.textContent = name;
    const countSpan = document.createElement('span');
    countSpan.className = 'count';
    countSpan.textContent = count.toLocaleString();
    label.append(check, nameSpan, countSpan);
    ui.hosts.append(label);
  }
  ui.hosts.hidden = false;
  showBranches();
}

function showBranches() {
  ui.branches.replaceChildren();
  const selected = chosenHosts();
  const sorted = [...branchCounts].filter(([key]) => selected.has(key.split('\t')[0])).sort((a, b) => b[1] - a[1]).slice(0, 30);
  for (const [key, count] of sorted) {
    const [, branch] = key.split('\t');
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'branch';
    button.title = 'Add this path prefix to the conversion filter';
    const name = document.createElement('span');
    name.textContent = branch;
    const amount = document.createElement('span');
    amount.className = 'count';
    amount.textContent = count.toLocaleString();
    button.append(name, amount);
    button.addEventListener('click', () => {
      const existing = ui.pathPrefixes.value.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
      if (!existing.includes(branch)) existing.push(branch);
      ui.pathPrefixes.value = existing.join('\n');
      ui.pathPrefixes.focus();
    });
    ui.branches.append(button);
  }
  ui.branches.hidden = sorted.length === 0;
}

function branchOf(rawPath) {
  const segments = rawPath.split('?')[0].split('/').filter(Boolean);
  if (!segments.length) return '/';
  if (segments.length === 1) return `/${segments[0]}`;
  const second = /^[0-9a-f-]{16,}$/i.test(segments[1]) ? '{id}' : segments[1];
  return `/${segments[0]}/${second}`;
}

async function inventory() {
  const file = ui.file.files?.[0];
  if (!file) { setStatus('Choose a Burp Save items XML file first.', 'error'); return; }
  setBusy(true);
  ui.errors.replaceChildren();
  hostCounts = new Map();
  branchCounts = new Map();
  let lastUpdate = 0;
  try {
    const count = await scanItems(file, item => {
      const itemHost = field(item, 'host')?.text?.trim()?.toLowerCase() ?? '';
      const itemPath = field(item, 'path')?.text?.trim() ?? '';
      hostCounts.set(itemHost, (hostCounts.get(itemHost) ?? 0) + 1);
      const key = `${itemHost}\t${branchOf(itemPath)}`;
      branchCounts.set(key, (branchCounts.get(key) ?? 0) + 1);
    }, (bytes, total, items) => {
      if (performance.now() - lastUpdate > 100 || bytes === total) {
        progress(bytes, total, items, 'Inventory');
        lastUpdate = performance.now();
      }
    });
    showHosts();
    setStatus(`Found ${count.toLocaleString()} Burp items across ${hostCounts.size} hosts. Select one or more hosts, then choose useful path branches.`, 'ok');
  } catch (error) { setStatus(error.message, 'error'); }
  finally { setBusy(false); }
}

async function savePart(filename, contents) {
  if (directoryHandle) {
    const handle = await directoryHandle.getFileHandle(filename, { create: true });
    const writer = await handle.createWritable();
    try { await writer.write(contents); await writer.close(); }
    catch (error) { await writer.abort(); throw error; }
    return;
  }
  // A click for each part avoids multi-download blocking and keeps memory bounded in Firefox.
  const url = URL.createObjectURL(new Blob([contents], { type: 'application/json' }));
  ui.pendingInfo.textContent = `${filename} · ${formatSize(utf8Bytes(contents))}`;
  ui.pendingLink.href = url;
  ui.pendingLink.download = filename;
  ui.pending.hidden = false;
  // Let the browser's default download action consume this href before the
  // converter reuses the link for the next part.
  await new Promise(resolve => ui.pendingLink.addEventListener('click', () => setTimeout(resolve, 0), { once: true }));
  ui.pending.hidden = true;
  setTimeout(() => URL.revokeObjectURL(url), 10000);
}

async function convert() {
  const file = ui.file.files?.[0];
  if (!file) { setStatus('Choose a Burp Save items XML file first.', 'error'); return; }
  const hosts = chosenHosts();
  if (!hosts.size) { setStatus('Run Inventory and select at least one exact host.', 'error'); return; }
  if (!/^[+-]\d{2}:\d{2}$/.test(ui.offset.value.trim())) { setStatus('Time offset must look like +05:30.', 'error'); return; }
  const prefixes = ui.pathPrefixes.value.split(/\r?\n/).map(line => line.trim()).filter(Boolean);
  const maxItems = ui.limit.value.trim() ? Number(ui.limit.value) : Infinity;
  if (!(maxItems > 0 && (Number.isSafeInteger(maxItems) || maxItems === Infinity))) { setStatus('Entry limit must be a positive integer or blank.', 'error'); return; }
  const base = (ui.prefix.value.trim() || 'capture').replace(/[^a-z0-9._-]+/gi, '-').slice(0, 60);
  const stamp = new Date().toISOString().replace(/[-:]/g, '').replace(/T|\..*$/g, '-').slice(0, 15);
  const nameBase = `${base}-${stamp}`;
  setBusy(true);
  ui.errors.replaceChildren();
  let scanned = 0, selected = 0, written = 0, skipped = 0, part = 0;
  const batcher = new HarPartBuilder();
  let lastUpdate = 0;
  async function save(partData) {
    if (!partData) return;
    const filename = `${nameBase}-part-${String(part + 1).padStart(4, '0')}.har`;
    await savePart(filename, partData.content);
    part++;
    written += partData.count;
    setStatus(`Created ${part} HAR part${part === 1 ? '' : 's'}; ${written.toLocaleString()} entries saved.`, 'ok');
  }
  try {
    await scanItems(file, async (item, index) => {
      scanned = index;
      const itemHost = field(item, 'host')?.text?.trim()?.toLowerCase() ?? '';
      if (!hosts.has(itemHost)) return;
      const itemPath = field(item, 'path')?.text?.trim() ?? '';
      if (prefixes.length && !prefixes.some(prefix => itemPath.startsWith(prefix))) return;
      if (selected >= maxItems) return;
      selected++;
      try {
        const json = JSON.stringify(toHarEntry(item, ui.offset.value.trim()));
        await save(batcher.add(json));
      } catch (error) {
        skipped++;
        if (skipped <= 25) showError(`Item ${index}: ${error.message}`);
      }
    }, (bytes, total, items) => {
      if (performance.now() - lastUpdate > 100 || bytes === total) {
        progress(bytes, total, items, 'Converting');
        lastUpdate = performance.now();
      }
    });
    await save(batcher.drain());
    setStatus(`Done. Scanned ${scanned.toLocaleString()} items; matched ${selected.toLocaleString()}; saved ${written.toLocaleString()} in ${part} HAR file${part === 1 ? '' : 's'}; skipped ${skipped}.`, 'ok');
    if (skipped > 25) showError(`${skipped - 25} more skipped items were omitted from this display.`);
  } catch (error) {
    setStatus(`Stopped: ${error.message}. Files already saved: ${part}; entries: ${written}.`, 'error');
  } finally { setBusy(false); }
}

ui.file.addEventListener('change', () => {
  const file = ui.file.files?.[0];
  ui.fileInfo.textContent = file ? `${file.name} · ${formatSize(file.size)}` : 'No file selected';
  ui.hosts.hidden = true;
  ui.branches.hidden = true;
  ui.hosts.replaceChildren();
  ui.branches.replaceChildren();
  ui.progress.value = 0;
  ui.progressText.textContent = '';
  setStatus(file ? 'Run Inventory to choose what to convert.' : 'Choose a Burp XML file.');
});

ui.folder.addEventListener('click', async () => {
  if (!window.showDirectoryPicker) { setStatus('This browser does not support folder saving. Use per-part downloads or open the page in Chrome/Edge.', 'error'); return; }
  try {
    directoryHandle = await window.showDirectoryPicker({ mode: 'readwrite' });
    ui.folderInfo.textContent = `Saving parts to: ${directoryHandle.name}`;
    ui.modeInfo.textContent = 'Conversion will save every part automatically to the selected folder.';
  } catch (error) {
    if (error.name !== 'AbortError') setStatus(`Cannot use output folder: ${error.message}`, 'error');
  }
});

ui.modeInfo.textContent = window.showDirectoryPicker
  ? 'Choose an output folder for automatic multi-part saving. Without one, click to download each part as it becomes ready.'
  : 'This browser will offer each HAR part for download. Click “Download part and continue” for every part.';
ui.inventory.addEventListener('click', inventory);
ui.convert.addEventListener('click', convert);
