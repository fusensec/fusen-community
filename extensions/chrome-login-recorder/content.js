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
      steps.push(step);
      chrome.storage.local.set({ steps });
    });
  }

  document.addEventListener("click", (e) => {
    push({ type: "click", selector: css(e.target) });
  }, true);
  document.addEventListener("input", (e) => {
    const el = e.target, tag = el.tagName.toLowerCase();
    if ((tag === "input" || tag === "textarea") && el.type !== "password") {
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
