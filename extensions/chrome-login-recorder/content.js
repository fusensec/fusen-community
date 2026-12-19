(() => {
  function css(el) {
    if (!el || el.nodeType !== 1) return "";
    if (el.id) return "#" + CSS.escape(el.id);
    for (const attr of ["data-testid", "name", "aria-label"]) {
      const v = el.getAttribute(attr);
      if (v) return el.tagName.toLowerCase() + "[" + attr + "=" + JSON.stringify(v) + "]";
    }
    const cls = (el.className || "").toString().trim().split(/\s+/).filter(Boolean);
    if (cls.length) return el.tagName.toLowerCase() + "." + cls.map(CSS.escape).join(".");
    return el.tagName.toLowerCase();
  }

  function push(step) {
    const selector = step.selector;
    if (!selector) return;
    chrome.storage.local.get({ recording: false, steps: [] }, (data) => {
      if (!data.recording) return;
      const steps = data.steps || [];
      // Drop earlier duplicate fill for same selector+value (e.g. password
      // placeholder from click, then again from typing).
      for (let i = steps.length - 1; i >= 0; i--) {
        if (step.type === "fill" && steps[i].type === "fill" &&
            steps[i].selector === step.selector && steps[i].value === step.value) {
          steps.splice(i, 1);
        }
      }
      const last = steps[steps.length - 1];
      if (step.type === "fill" && last && last.type === "fill" && last.selector === step.selector) {
        steps[steps.length - 1] = step;  // coalesce per-keystroke fills, keep final value
      } else if (step.type === "fill" && last && last.type === "click" && last.selector === step.selector) {
        steps[steps.length - 1] = step;  // drop redundant click before fill
      } else {
        steps.push(step);
      }
      chrome.storage.local.set({ steps });
    });
  }

  document.addEventListener("click", (e) => {
    const el = e.target;
    if (el && el.tagName && el.tagName.toLowerCase() === "input" && el.type === "password") {
      // Never record the value: insert an env-var placeholder instead.
      push({ type: "fill", selector: css(el), value: "${env:FUSEN_PASS}" });
    } else {
      push({ type: "click", selector: css(el) });
    }
  }, true);
  document.addEventListener("input", (e) => {
    const el = e.target, tag = el.tagName.toLowerCase();
    if (tag === "input" && el.type === "password") {
      push({ type: "fill", selector: css(el), value: "${env:FUSEN_PASS}" });
    } else if (tag === "input" || tag === "textarea") {
      push({ type: "fill", selector: css(el), value: el.value });
    }
  }, true);
  document.addEventListener("change", (e) => {
    const el = e.target, tag = el.tagName.toLowerCase();
    if (tag === "select") {
      push({ type: "select", selector: css(el), value: el.value });
    } else if (tag === "input" && (el.type === "checkbox" || el.type === "radio")) {
      push({ type: "check", selector: css(el) });
    }
  }, true);
  document.addEventListener("keydown", (e) => {
    if (e.key === "Enter") push({ type: "press", selector: css(e.target), key: "Enter" });
  }, true);
})();
