// Small interactions: sections that open and close smoothly, and copy buttons.
const STILL = matchMedia("(prefers-reduced-motion: reduce)").matches;
const EASE = "cubic-bezier(0.32, 0.72, 0, 1)";

// Works for every <details> on the page, including ones added later.
export function smoothDetails() {
  const running = new WeakMap();
  document.addEventListener("click", (event) => {
    const summary = event.target.closest?.("summary");
    const box = summary?.parentElement;
    if (STILL || !box || box.tagName !== "DETAILS" || !box.animate) return;
    event.preventDefault();
    const before = box.offsetHeight;
    const opening = !box.open || running.get(box)?.closing === true;
    running.get(box)?.animation.cancel();
    box.open = true;
    const style = getComputedStyle(box);
    const frame = ["paddingTop", "paddingBottom", "borderTopWidth", "borderBottomWidth"].reduce((sum, key) => sum + parseFloat(style[key]), 0);
    const after = opening ? box.offsetHeight : summary.offsetHeight + frame;
    box.classList.toggle("closing", !opening);
    box.style.overflow = "hidden";
    const animation = box.animate({ height: [`${before}px`, `${after}px`] }, { duration: 500, easing: EASE });
    running.set(box, { animation, closing: !opening });
    animation.onfinish = () => {
      box.open = opening;
      box.style.overflow = "";
      box.classList.remove("closing");
      running.delete(box);
    };
  });
}

// Tabs that each show one panel. The arrow keys move between them.
export function tabList(list) {
  const tabs = [...list.querySelectorAll('[role="tab"]')];
  const pick = (chosen) => {
    for (const tab of tabs) {
      const mine = tab === chosen;
      tab.setAttribute("aria-selected", String(mine));
      tab.tabIndex = mine ? 0 : -1;
      document.getElementById(tab.dataset.panel).hidden = !mine;
    }
  };
  tabs.forEach((tab, index) => {
    tab.addEventListener("click", () => pick(tab));
    tab.addEventListener("keydown", (event) => {
      const step = { ArrowLeft: -1, ArrowRight: 1 }[event.key];
      if (!step) return;
      const next = tabs[(index + step + tabs.length) % tabs.length];
      next.focus();
      pick(next);
    });
  });
}

export function copyButtons() {
  for (const button of document.querySelectorAll(".copy")) {
    const source = document.getElementById(button.dataset.copy);
    const label = button.querySelector("span");
    let reset;
    button.addEventListener("click", async () => {
      clearTimeout(reset);
      try {
        await navigator.clipboard.writeText(source.textContent.trim());
        button.classList.add("copied");
        label.textContent = "Copied";
      } catch {
        // Without clipboard access the command is selected, ready for the keyboard.
        getSelection().selectAllChildren(source);
        label.textContent = "Press copy keys";
      }
      reset = setTimeout(() => {
        button.classList.remove("copied");
        label.textContent = "Copy";
      }, 2000);
    });
  }
}

// Stops what loops for decoration, until resumed or the tab is closed. Where the system asks for reduced
// motion nothing loops, so there is nothing to offer.
export function motionSwitch(button, changed) {
  button.hidden = STILL;
  button.addEventListener("click", () => {
    const on = button.getAttribute("aria-pressed") !== "true";
    button.setAttribute("aria-pressed", String(on));
    document.documentElement.classList.toggle("still", on);
    changed(on);
  });
}

// Light, dark or whatever the system says. The choice lasts as long as the tab: the page stores nothing.
export function themeSwitch(box) {
  const root = document.documentElement;
  const buttons = [...box.querySelectorAll("[data-choice]")];
  let fading;

  const apply = (button) => {
    const choice = button.dataset.choice;
    if (choice === "system") delete root.dataset.theme;
    else root.dataset.theme = choice;
    box.dataset.at = buttons.indexOf(button);
    box.classList.add("moved");
    for (const other of buttons) {
      other.setAttribute("aria-checked", String(other === button));
      other.tabIndex = other === button ? 0 : -1;
    }
  };

  function pick(button) {
    if (button.getAttribute("aria-checked") === "true") return;
    if (STILL) return apply(button);
    if (!document.startViewTransition) {
      root.classList.add("theming");
      apply(button);
      clearTimeout(fading);
      return void (fading = setTimeout(() => root.classList.remove("theming"), 700));
    }
    const at = button.getBoundingClientRect();
    const x = at.left + at.width / 2;
    const y = at.top + at.height / 2;
    const reach = Math.hypot(Math.max(x, innerWidth - x), Math.max(y, innerHeight - y));
    const change = document.startViewTransition(() => apply(button));
    // A transition that is skipped still applies the theme.
    change.ready.then(() => root.animate(
      { clipPath: [`circle(0px at ${x}px ${y}px)`, `circle(${reach}px at ${x}px ${y}px)`] },
      { duration: 900, easing: EASE, pseudoElement: "::view-transition-new(root)" },
    )).catch(() => {});
  }

  buttons.forEach((button, index) => {
    button.addEventListener("click", () => pick(button));
    button.addEventListener("keydown", (event) => {
      const step = { ArrowLeft: -1, ArrowUp: -1, ArrowRight: 1, ArrowDown: 1 }[event.key];
      if (!step) return;
      event.preventDefault();
      const next = buttons[(index + step + buttons.length) % buttons.length];
      next.focus();
      pick(next);
    });
  });
}

// The header stays with the page. `mark` sits at the very top: once it is out of sight, something is under the header.
export function stickyHeader(bar, mark, report) {
  const watch = (node, margin, seen) => new IntersectionObserver((entries) => seen(entries.at(-1).isIntersecting), { rootMargin: margin }).observe(node);
  watch(mark, "0px", (visible) => bar.classList.toggle("raised", !visible));
  // Whether the report still reaches the top of the screen, where the header would share the row with the verdict.
  watch(report, "0px 0px -90% 0px", (visible) => bar.classList.toggle("past", !visible));
}

// The wait for Claude. The bar is placed by the stage the request has really reached; within a stage it
// creeps towards that stage's end, or follows `done` (0 to 1) where the answer itself shows how far it is.
const STAGES = [{ from: 0, to: 15, pace: 3 }, { from: 15, to: 60, pace: 30 }, { from: 60, to: 95, pace: 40 }];

export function waiting(box) {
  const part = (selector) => box.querySelector(selector);
  const steps = [...box.querySelectorAll(".wait-steps li")];
  const bar = part(".wait-bar");
  let timer, started, since, stage, value, done;

  function draw() {
    const { from, to, pace } = STAGES[stage];
    const share = done ?? 1 - Math.exp(-(performance.now() - since) / 1000 / pace);
    value = Math.max(value, from + (to - from) * Math.min(share, 1));
    bar.firstElementChild.style.transform = `scaleX(${value / 100})`;
    bar.setAttribute("aria-valuenow", String(Math.round(value)));
    const seconds = Math.floor((performance.now() - started) / 1000);
    part("#wait-time").textContent = `${Math.floor(seconds / 60)}:${String(seconds % 60).padStart(2, "0")}`;
  }

  function reach(next, title, { detail, share } = {}) {
    if (next !== stage) {
      stage = next;
      since = performance.now();
      done = undefined;
      steps.forEach((step, index) => (step.className = index < next ? "past" : index === next ? "now" : ""));
      part("#wait-title").textContent = title;
    }
    if (detail !== undefined) part("#wait-detail").textContent = detail;
    if (share !== undefined) done = share;
    draw();
  }

  function end() {
    clearInterval(timer);
    timer = undefined;
    box.hidden = true;
  }

  function begin(anchor, title, detail) {
    end();
    anchor.after(box);
    box.hidden = false;
    started = performance.now();
    stage = undefined;
    value = 0;
    reach(0, title, { detail });
    timer = setInterval(draw, 250);
    box.scrollIntoView({ behavior: STILL ? "auto" : "smooth", block: "nearest" });
  }

  return { begin, reach, end };
}
