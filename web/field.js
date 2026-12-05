// The moving backdrop: a halftone sheet with a slow wave, stray code and red flags, and now and then one gets caught.
const GAP = 24;
// Decoration only: ordinary punctuation, and words that should make a reader look twice.
const MARKS = ["{", "}", ";", "=>", "()", "0x", "$", "&&", "<>", "[]", "||", "!=", "::", "/*", "*/", "#!", "^=", ">>", "${}", "...", "?.", "|", "\\x", "0b"];
const FLAGS = ["eval", "exec", "atob", "base64", "| sh", "postinstall", "Function()", "_0x4f2a", "token", ".env", "wallet", "keychain", "U+202E", "U+200B", "rm -rf", "chmod +x", "sudo", "powershell", "Invoke-Expression", "runOn", "folderOpen", "git hook", "xor", "decode", "spawn", "AKIA****", "ignore previous", "red flag", "warning", "sus"];
// These are shown in red, the rest of the flags in orange.
const ALARMS = new Set(["eval", "exec", "rm -rf", "red flag", "warning", "| sh", "_0x4f2a"]);
// Nothing is written over text or controls.
const CLEAR = ".links, .brand, .statement h1, .statement p, .drop, .stage, .proof, .entity, .verdict, .tagline p, .route";
const any = (list) => list[Math.floor(Math.random() * list.length)];
const STILL = matchMedia("(prefers-reduced-motion: reduce)").matches;
// Every backdrop on the page stops and starts together.
const painters = new Set();
let held = false;

export function hold(on) {
  held = on;
  for (const run of painters) run();
}

export function backdrop(host) {
  const canvas = document.createElement("canvas");
  canvas.className = "backdrop";
  canvas.setAttribute("aria-hidden", "true");
  host.prepend(canvas);
  const paint = canvas.getContext("2d");
  let width = 0;
  let height = 0;
  let marks = [];
  let catches = [];
  let time = 0;
  let last = 0;
  let next = 800;
  let seen = true;
  let frame;
  let busy = false;
  const pointer = { x: -999, y: -999 };

  // A free spot for `text`: clear of the page's content and of the marks already placed.
  function pick(text = "", self) {
    const half = text.length * 3.6;
    const crowds = (spot) => marks.some((m) => m !== self && Math.abs(m.y - spot.y) < GAP && Math.abs(m.x - spot.x) < half + m.text.length * 3.6 + 12);
    const box = host.getBoundingClientRect();
    const taken = [...host.querySelectorAll(CLEAR)].map((node) => node.getBoundingClientRect()).filter((r) => r.width);
    let spot;
    for (let tries = 0; tries < 12; tries += 1) {
      spot = { x: Math.floor(Math.random() * (width / GAP)) * GAP + GAP / 2, y: Math.floor(Math.random() * (height / GAP)) * GAP + GAP / 2 };
      const x = spot.x + box.left;
      const y = spot.y + box.top;
      if (!crowds(spot) && !taken.some((r) => x > r.left - 64 && x < r.right + 64 && y > r.top - 24 && y < r.bottom + 40)) return spot;
    }
    return { x: -999, y: -999 };
  }

  function size() {
    const ratio = Math.min(devicePixelRatio || 1, 2);
    width = host.clientWidth;
    height = host.clientHeight;
    canvas.width = width * ratio;
    canvas.height = height * ratio;
    paint.setTransform(ratio, 0, 0, ratio, 0, 0);
    marks = [];
    for (let index = 0; index < Math.round((width * height) / 11000); index += 1) {
      const flag = index % 3 === 0;
      const text = any(flag ? FLAGS : MARKS);
      marks.push({ ...pick(text), flag, text, phase: Math.random() * 6.3, speed: 0.4 + Math.random() * 0.7 });
    }
    draw();
  }

  function draw() {
    paint.clearRect(0, 0, width, height);
    for (let y = GAP / 2; y < height; y += GAP) {
      for (let x = GAP / 2; x < width; x += GAP) {
        const wave = Math.sin(x / 170 + time) + Math.sin(y / 120 - time * 0.7) + Math.sin((x + y) / 260 + time * 0.45);
        const near = Math.max(0, 1 - Math.hypot(x - pointer.x, y - pointer.y) / 150);
        // Quieter behind the headline and the intake, which sit in the middle.
        const edge = Math.min(1, Math.hypot((x - width / 2) / (width * 0.42), (y - height / 2) / (height * 0.5)));
        const strength = Math.max(0, wave / 3) * (0.25 + 0.75 * edge);
        // The pointer only lifts the dots a little, so they never compete with the text in front.
        const lift = near * near;
        const dot = 1 + strength * 3.5 + lift * 1.2;
        paint.fillStyle = `rgba(${86 + lift * 50}, ${112 + lift * 60}, 255, ${0.28 + Math.min(strength, 1) * 0.65 * (1 - lift) + lift * 0.3})`;
        paint.fillRect(x - dot / 2, y - dot / 2, dot, dot);
      }
    }
    paint.font = '500 12px "Geist Mono Variable", ui-monospace, monospace';
    paint.textAlign = "center";
    paint.textBaseline = "middle";
    for (const mark of marks) {
      const wave = Math.sin(time * 1.6 * mark.speed + mark.phase);
      // Each time a mark has faded out it comes back somewhere else as something else.
      if (wave <= 0) mark.spent = true;
      else if (mark.spent) {
        const text = any(mark.flag ? FLAGS : MARKS);
        Object.assign(mark, pick(text, mark), { spent: false, text });
      }
      if (wave <= 0) continue;
      const edge = Math.min(1, Math.hypot((mark.x - width / 2) / (width * 0.4), (mark.y - height / 2) / (height * 0.55)));
      // Kept faint: the words are atmosphere, the page in front is what gets read.
      const shade = wave * (0.1 + 0.32 * edge);
      paint.fillStyle = mark.flag ? `rgba(${ALARMS.has(mark.text) ? "255, 138, 128" : "255, 176, 92"}, ${shade})` : `rgba(196, 240, 255, ${shade * 0.8})`;
      if (mark.flag) {
        const half = paint.measureText(mark.text).width / 2 + 6;
        paint.save();
        paint.fillStyle = `rgba(9, 35, 79, ${wave * edge * 0.7})`;
        paint.fillRect(mark.x - half, mark.y - 10, half * 2, 20);
        paint.restore();
      }
      paint.fillText(mark.text, mark.x, mark.y);
    }
    for (const caught of catches) {
      const age = caught.age / 2200;
      const fade = Math.sin(Math.min(age, 1) * Math.PI) * 0.5;
      paint.strokeStyle = `rgba(255, 158, 44, ${fade})`;
      paint.fillStyle = paint.strokeStyle;
      paint.lineWidth = 1.5;
      paint.beginPath();
      paint.arc(caught.x, caught.y, 16 + (1 - Math.min(age * 2, 1)) * 14, 0, 6.3);
      paint.stroke();
      paint.beginPath();
      paint.moveTo(caught.x + 12, caught.y + 12);
      paint.lineTo(caught.x + 24, caught.y + 24);
      paint.stroke();
      // The glass names what it caught underneath.
      paint.fillStyle = `rgba(9, 35, 79, ${fade})`;
      const half = paint.measureText(caught.text).width / 2 + 8;
      paint.fillRect(caught.x - half, caught.y + 28, half * 2, 20);
      paint.fillStyle = paint.strokeStyle;
      paint.fillText(caught.text, caught.x, caught.y + 38);
    }
  }

  function tick(now) {
    frame = requestAnimationFrame(tick);
    const passed = Math.min(now - last, 100);
    if (passed < 33) return;
    last = now;
    time += (passed / 1000) * (busy ? 2.8 : 0.7);
    next -= passed;
    if (next <= 0) {
      catches.push({ ...pick(), text: any(FLAGS), age: 0 });
      next = busy ? 260 : 2600;
    }
    catches = catches.filter((caught) => (caught.age += passed) < 2200);
    draw();
  }

  // Runs only while someone can see it.
  function run() {
    cancelAnimationFrame(frame);
    if (!STILL && !held && seen && !document.hidden) frame = requestAnimationFrame(tick);
  }

  painters.add(run);
  new ResizeObserver(size).observe(host);
  new IntersectionObserver(([entry]) => {
    seen = entry.isIntersecting;
    run();
  }).observe(host);
  document.addEventListener("visibilitychange", run);
  if (!STILL) {
    host.addEventListener("pointermove", (event) => {
      const box = host.getBoundingClientRect();
      pointer.x = event.clientX - box.left;
      pointer.y = event.clientY - box.top;
    });
    host.addEventListener("pointerleave", () => (pointer.x = pointer.y = -999));
  }
  return { hurry: (on) => (busy = on) };
}
