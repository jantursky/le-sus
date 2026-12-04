// Runs the Python scanner off the main thread. Files live only in this worker's memory.
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.mjs";
const WORK = "/work";
const MAX_FILE = 2 * 1024 * 1024;
const MAX_BINARY = 12 * 1024 * 1024;
const MAX_LOCKFILE = 20 * 1024 * 1024;
const LOCKFILE = /(?:^|\/)(package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml)$/i;
const BINARY = /\.(pdf|docx?|docm|dot[xm]?|xls[xmb]?|xlam|xlt[mx]|ppt[xm]?|pps[xm]|potm|ppam|rtf|png|jpe?g|gif|webp|bmp)$/i;
const limitFor = (path) => (BINARY.test(path) ? MAX_BINARY : LOCKFILE.test(path) ? MAX_LOCKFILE : MAX_FILE);
const MAX_TOTAL = 150 * 1024 * 1024;
const MAX_METADATA = 150 * 1024 * 1024;
const MAX_ARTIFACT = 60 * 1024 * 1024;
const PARALLEL = 8;
const REPOSITORY_TIME = 180000;
const REQUEST_TIME = 30000;
const ARCHIVE_TIME = 180000;
const FOLLOW_ROUNDS = 10;
const SKIPPED = new Set(["node_modules", ".venv", "venv", "__pycache__", ".next", ".codegraph"]);
const ARCHIVE = /\.(zip|whl|egg|tar|tar\.gz|tgz|tar\.bz2|tar\.xz)$/i;

let engine;

async function load() {
  // A static import from the CDN would be governed by worker-src, which stays limited to this site.
  const { loadPyodide } = await import(PYODIDE);
  const pyodide = await loadPyodide();
  const response = await fetch("lesus.zip");
  if (!response.ok) throw new Error("The scanner could not be downloaded.");
  pyodide.unpackArchive(await response.arrayBuffer(), "zip", { extractDir: "/scanner" });
  pyodide.runPython("import sys; sys.path.insert(0, '/scanner'); import bridge");
  return pyodide;
}

function http(method, url, body) {
  const request = new XMLHttpRequest();
  request.open(method, url, false);
  // npm rejects preflight requests, so a GET carries no extra headers.
  if (body !== undefined && body !== null) request.setRequestHeader("Content-Type", "application/json");
  request.send(body ?? null);
  return { status: request.status, text: request.responseText };
}

function clear(FS, path) {
  for (const name of FS.readdir(path)) {
    if (name === "." || name === "..") continue;
    const child = `${path}/${name}`;
    if (FS.isDir(FS.lstat(child).mode)) {
      clear(FS, child);
      FS.rmdir(child);
    } else {
      FS.unlink(child);
    }
  }
}

// A folder the user picked is never skipped itself, only dependency folders inside it.
function skippedAt(parts) {
  return parts.slice(1, -1).findIndex((part) => SKIPPED.has(part)) + 1;
}

function split(path) {
  const parts = path.split("/").filter((part) => part !== "" && part !== ".");
  if (!parts.length || parts.includes("..")) throw new Error("A file has an unsafe path.");
  return parts;
}

async function write(FS, parts, file, used) {
  // Oversized files are only reported, so their content is never read.
  const limit = limitFor(parts.at(-1));
  const oversized = file.size > limit && !ARCHIVE.test(parts.at(-1));
  used.bytes += oversized ? limit : file.size;
  if (used.bytes > MAX_TOTAL) throw new Error("This is more than 150 MB. Use the command line for large targets.");
  const data = oversized ? new Uint8Array(limit + 1) : new Uint8Array(await file.arrayBuffer());
  FS.mkdirTree([WORK, ...parts.slice(0, -1)].join("/"));
  FS.writeFile([WORK, ...parts].join("/"), data);
}

// Writes everything outside dependency folders and returns the rest, by path, for loading on demand.
async function store(FS, files, used) {
  const held = new Map();
  for (const { path, file } of files) {
    const parts = split(path);
    const skipped = skippedAt(parts);
    if (skipped > 0) {
      // The scanner skips dependency folders; an empty folder is enough for it to say so.
      FS.mkdirTree([WORK, ...parts.slice(0, skipped + 1)].join("/"));
      held.set(parts.join("/"), file);
    } else {
      await write(FS, parts, file, used);
    }
  }
  return held;
}

// Registries only; the page's content security policy allows no other place.
async function grab(url, limit, time = ARCHIVE_TIME) {
  const response = await fetch(url, { credentials: "omit", referrerPolicy: "no-referrer", signal: AbortSignal.timeout(time) });
  if (response.status === 404) return null;
  if (!response.ok) throw new Error(`the registry answered ${response.status}`);
  const parts = [];
  let size = 0;
  for (const reader = response.body.getReader(); ; ) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.length;
    if (size > limit) {
      await reader.cancel();
      throw new Error(`download larger than ${limit / 1024 / 1024} MiB`);
    }
    parts.push(value);
  }
  return new Uint8Array(await new Blob(parts).arrayBuffer());
}

// Resolves with the bridge's answer as text, or with {error} for something the visitor can fix.
async function checkPackage(pyodide, bridge, target) {
  const address = JSON.parse(bridge.package_address(target));
  if (address.error) return address;
  let metadata;
  try {
    metadata = await grab(address.url, MAX_METADATA);
  } catch (error) {
    return { error: `The registry could not be read: ${error.message}.` };
  }
  const planned = JSON.parse(bridge.package_plan(target, metadata ? new TextDecoder().decode(metadata) : undefined));
  if (planned.error) return planned;
  const saved = {};
  const failures = {};
  for (const [index, url] of planned.downloads.entries()) {
    try {
      const body = await grab(url, MAX_ARTIFACT);
      if (!body) throw new Error("no longer available");
      saved[url] = `${WORK}/download-${index}`;
      pyodide.FS.writeFile(saved[url], body);
    } catch (error) {
      failures[url] = error.message;
    }
  }
  return JSON.parse(bridge.package_examine(JSON.stringify(saved), JSON.stringify(failures), http));
}

// Fetches a batch of repository files, a few at a time, and hands each to the scanner's side.
async function gather(pyodide, bridge, downloads, deadline) {
  let next = 0;
  let done = 0;
  const one = async () => {
    while (next < downloads.length) {
      const position = next++;
      let saved = "";
      let failure = "time limit reached, not downloaded";
      if (Date.now() < deadline) {
        try {
          const body = await grab(downloads[position], limitFor(downloads[position]), REQUEST_TIME);
          if (!body) throw new Error("not found");
          saved = `${WORK}/part-${position}`;
          pyodide.FS.writeFile(saved, body);
        } catch {
          failure = "download failed";
        }
      }
      bridge.repository_save(position, saved, failure);
      done += 1;
      if (done % 10 === 0 || done === downloads.length) self.postMessage({ type: "progress", text: `Downloaded ${done} of ${downloads.length} files` });
    }
  };
  await Promise.all(Array.from({ length: PARALLEL }, one));
}

async function checkRepository(pyodide, bridge, target) {
  const first = JSON.parse(bridge.repository_survey(target, http));
  if (first.error) return first;
  if (first.result) return first.result;
  const deadline = Date.now() + REPOSITORY_TIME;
  let downloads = first.downloads;
  // Files may point at further files, in folders that are otherwise left out.
  for (let round = 0; downloads.length && round <= FOLLOW_ROUNDS; round += 1) {
    await gather(pyodide, bridge, downloads, deadline);
    downloads = JSON.parse(bridge.repository_follow()).downloads;
  }
  return JSON.parse(bridge.repository_examine(target, http));
}

self.onmessage = async ({ data }) => {
  try {
    engine ??= load();
    const pyodide = await engine;
    self.postMessage({ type: "scanning" });
    pyodide.FS.mkdirTree(WORK);
    clear(pyodide.FS, WORK);
    const bridge = pyodide.pyimport("bridge");
    if (data.named) {
      const check = /^(npm|pypi):/.test(data.named) ? checkPackage : checkRepository;
      const answer = await check(pyodide, bridge, data.named);
      bridge.destroy();
      clear(pyodide.FS, WORK);
      self.postMessage(answer.error ? { type: "failed", message: answer.error } : { type: "done", ...answer });
      return;
    }
    const used = { bytes: 0 };
    const held = await store(pyodide.FS, data.files, used);
    // Triggers may start files inside dependency folders; load exactly those.
    for (const path of JSON.parse(bridge.referenced(`${WORK}/${data.target}`))) {
      const full = `${data.target}/${path}`;
      if (held.has(full)) await write(pyodide.FS, split(full), held.get(full), used);
    }
    const result = bridge.scan(`${WORK}/${data.target}`, data.online, http);
    bridge.destroy();
    clear(pyodide.FS, WORK);
    self.postMessage({ type: "done", ...JSON.parse(result) });
  } catch (error) {
    engine = undefined;
    const message = String(error?.message ?? error).trim().split("\n").pop();
    self.postMessage({ type: "failed", message });
  }
};

self.postMessage({ type: "ready" });
