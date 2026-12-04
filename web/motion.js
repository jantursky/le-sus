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
