// Runs the Python scanner off the main thread. Files live only in this worker's memory.
const PYODIDE = "https://cdn.jsdelivr.net/pyodide/v314.0.8/full/pyodide.mjs";
const WORK = "/work";
const MAX_FILE = 2 * 1024 * 1024;
const MAX_TOTAL = 150 * 1024 * 1024;
const SKIPPED = new Set(["node_modules", ".venv", "venv", "__pycache__", ".next", ".codegraph"]);
const ARCHIVE = /\.(zip|tar|tar\.gz|tgz|tar\.bz2|tar\.xz)$/i;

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
  const oversized = file.size > MAX_FILE && !ARCHIVE.test(parts.at(-1));
  used.bytes += oversized ? MAX_FILE : file.size;
  if (used.bytes > MAX_TOTAL) throw new Error("This is more than 150 MB. Use the command line for large targets.");
  const data = oversized ? new Uint8Array(MAX_FILE + 1) : new Uint8Array(await file.arrayBuffer());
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

self.onmessage = async ({ data }) => {
  try {
    engine ??= load();
    const pyodide = await engine;
    self.postMessage({ type: "scanning" });
    pyodide.FS.mkdirTree(WORK);
    clear(pyodide.FS, WORK);
    const used = { bytes: 0 };
    const held = await store(pyodide.FS, data.files, used);
    const bridge = pyodide.pyimport("bridge");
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
