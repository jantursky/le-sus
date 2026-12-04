// Everything from a scanned target is placed with textContent, never as markup.
const $ = (id) => document.getElementById(id);
const drop = $("drop");
const status = $("status");
const results = $("results");
const VERDICTS = {
  "HIGH-RISK INDICATORS": ["high", "High risk indicators", "Do not run or install this until every high finding is explained."],
  "NEEDS REVIEW": ["medium", "Needs review", "Some things deserve a closer look before you run this."],
  "INCOMPLETE": ["unknown", "Incomplete", "Parts were not analyzed, so no conclusion is possible for them."],
  "NO KNOWN INDICATORS": ["clear", "No known indicators", "Nothing known matched. This does not show the target is safe."],
};

const MAX_FILES = 20000;
const MAX_LISTED = 200000;
const TOO_MANY = "This has too many files for the browser. Use the command line for large targets.";
// Folders the scanner leaves out do not count against the limit; git objects are not analyzed either.
const inDependencies = (path) => /^[^/]+\/(?:.*\/)?(?:node_modules|\.venv|venv|__pycache__|\.next|\.codegraph)\/|(?:^|\/)\.git\/objects\//.test(path);

let worker;
let busy = false;
let markdown = "";
let label = "";

function start() {
  worker = new Worker("worker.js", { type: "module" });
  worker.onmessage = ({ data }) => {
    if (data.type === "scanning") say(`Scanning ${label}`, true);
    if (data.type === "done") finish(data);
    if (data.type === "failed") fail(data.message);
  };
  worker.onerror = () => {
    // Restarted by the next scan, so a worker that cannot load does not loop.
    worker.terminate();
    worker = undefined;
    fail("The scanner engine could not start. Check your connection and try again.");
  };
}

function say(text, working = false) {
  status.textContent = text;
  status.hidden = !text;
  status.classList.toggle("working", working);
  status.classList.remove("error");
  $("cancel").hidden = !working;
}

function fail(message) {
  busy = false;
  say(message);
  status.classList.add("error");
}

function element(tag, className, text) {
  const node = document.createElement(tag);
  if (className) node.className = className;
  if (text !== undefined) node.textContent = text;
  return node;
}

function finish({ report, markdown: text }) {
  busy = false;
  markdown = text;
  say("");
  const [tone, title, advice] = VERDICTS[report.verdict] ?? VERDICTS.INCOMPLETE;
  $("verdict").className = `verdict ${tone}`;
  $("verdict-title").textContent = title;
  $("verdict-advice").textContent = advice;
  $("verdict-target").textContent = label;

  const list = $("findings");
  list.replaceChildren();
  for (const finding of report.findings) {
    const item = element("li", "finding");
    const head = element("p", "finding-head");
    head.append(element("span", `badge ${finding.severity}`, finding.severity), element("span", "rule", finding.rule), element("span", "", finding.title));
    item.append(head, element("p", "where", finding.path + (finding.line ? `:${finding.line}` : "")));
    if (finding.evidence) item.append(element("code", "evidence", finding.evidence));
    list.append(item);
  }
  if (!report.findings.length) list.append(element("li", "finding empty", "No findings."));

  const coverage = $("coverage");
  coverage.replaceChildren(
    element("li", "", `Text files analyzed: ${report.coverage.analyzed}`),
    element("li", "", `Registry lookups: ${report.coverage.online}`),
    ...Object.entries(report.coverage.skipped).map(([reason, paths]) => {
      const more = paths.length > 5 ? ` and ${paths.length - 5} more` : "";
      return element("li", "", `${reason} (${paths.length}): ${paths.slice(0, 5).join(", ")}${more}`);
    }),
    element("li", "", "Never covered: behavior at runtime, contents of dependencies, binaries and images"),
  );
  results.hidden = false;
  $("verdict-title").focus();
}

// files: [{path, file}]. A lone file is scanned as a file, a folder as a folder.
function scan(files) {
  if (busy) return;
  if (files.length > MAX_LISTED) return fail(TOO_MANY);
  if (!files.length) return fail("There is nothing to scan in that selection.");
  if (files.filter(({ path }) => !inDependencies(path)).length > MAX_FILES) return fail(TOO_MANY);
  const tops = new Set(files.map(({ path }) => path.split("/")[0]));
  const folder = tops.size === 1 && files[0].path.includes("/");
  let target;
  if (folder) {
    target = [...tops][0];
    label = target;
  } else if (files.length === 1) {
    target = files[0].path;
    label = target;
  } else {
    files = files.map(({ path, file }) => ({ path: `selection/${path}`, file }));
    target = "selection";
    label = `${files.length} files`;
  }
  busy = true;
  results.hidden = true;
  say("Loading the scanner. The first time downloads about 6 MB.", true);
  if (!worker) start();
  worker.postMessage({ files, target, online: $("online").checked });
}

const picked = (input) => [...input.files].map((file) => ({ path: file.webkitRelativePath || file.name, file }));

async function walk(entry, prefix, found) {
  if (found.length > MAX_LISTED) return;
  if (entry.isFile) {
    const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
    found.push({ path: prefix + entry.name, file });
    return;
  }
  const reader = entry.createReader();
  for (;;) {
    const batch = await new Promise((resolve, reject) => reader.readEntries(resolve, reject));
    if (!batch.length) return;
    for (const child of batch) await walk(child, `${prefix}${entry.name}/`, found);
  }
}

for (const type of ["dragenter", "dragover"]) {
  drop.addEventListener(type, (event) => {
    event.preventDefault();
    drop.classList.add("over");
  });
}
drop.addEventListener("dragleave", () => drop.classList.remove("over"));
drop.addEventListener("drop", async (event) => {
  event.preventDefault();
  drop.classList.remove("over");
  const entries = [...event.dataTransfer.items].map((item) => item.webkitGetAsEntry?.()).filter(Boolean);
  const loose = [...event.dataTransfer.files].map((file) => ({ path: file.name, file }));
  try {
    const found = [];
    for (const entry of entries) await walk(entry, "", found);
    scan(entries.length ? found : loose);
  } catch {
    fail("Some of those files could not be read.");
  }
});
// A file dropped beside the target must not make the browser open it.
for (const type of ["dragover", "drop"]) window.addEventListener(type, (event) => event.preventDefault());

for (const [button, input] of [["choose-file", "file"], ["choose-folder", "folder"]]) {
  $(button).addEventListener("click", () => $(input).click());
  $(input).addEventListener("change", () => {
    scan(picked($(input)));
    $(input).value = "";
  });
}

$("cancel").addEventListener("click", () => {
  worker?.terminate();
  busy = false;
  start();
  say("Scan cancelled.");
});

$("download").addEventListener("click", () => {
  const link = element("a");
  link.href = URL.createObjectURL(new Blob([markdown], { type: "text/markdown" }));
  link.download = "le-sus-report.md";
  link.click();
  URL.revokeObjectURL(link.href);
});

start();
