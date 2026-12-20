(() => {
  "use strict";
  const api = typeof chrome !== "undefined" ? chrome : browser;
  const isTop = window.top === window;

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

  function storageGet(defaults) {
    return new Promise((resolve) => {
      try {
        const maybe = api.storage.local.get(defaults, (data) => resolve(data || defaults));
        if (maybe && typeof maybe.then === "function") maybe.then(resolve).catch(() => resolve(defaults));
      } catch (e) { resolve(defaults); }
    });
  }
  function storageSet(obj) {
    return new Promise((resolve) => {
      try {
        const maybe = api.storage.local.set(obj, () => resolve());
        if (maybe && typeof maybe.then === "function") maybe.then(resolve).catch(resolve);
      } catch (e) { resolve(); }
    });
  }

  // Serialize writes so a navigate from page-load cannot race a click/fill.
  let chain = Promise.resolve();
  function push(step) {
    if (!step || (!step.selector && step.type !== "navigate")) return chain;
    chain = chain.then(async () => {
      const data = await storageGet({ recording: false, steps: [] });
      if (!data.recording) return;
      const steps = Array.isArray(data.steps) ? data.steps : [];
      const last = steps[steps.length - 1];
      if (step.type === "navigate") {
        // Dedupe: start-page duplicate, link-click + page-load double record,
        // and SPA history events for the URL we are already on.
        if (last && last.type === "navigate" && last.url === step.url) return;
        if (last && last.type === "expect_url") return;
        steps.push(step);
      } else if (step.type === "fill") {
        for (let i = steps.length - 1; i >= 0; i--) {
          if (steps[i].type === "fill" && steps[i].selector === step.selector &&
              steps[i].value === step.value) steps.splice(i, 1);
        }
        const tail = steps[steps.length - 1];
        if (tail && tail.type === "fill" && tail.selector === step.selector) {
          steps[steps.length - 1] = step; // coalesce per-keystroke fills
        } else if (tail && tail.type === "click" && tail.selector === step.selector) {
          steps[steps.length - 1] = step; // drop redundant click before fill
        } else {
          steps.push(step);
        }
      } else {
        if (last && last.type === step.type && last.selector === step.selector &&
            step.type === "click") return; // double-fired click
        steps.push(step);
      }
      await storageSet({ steps });
    }).catch(() => {});
    return chain;
  }

  function recordNavigate(url) {
    if (!isTop || !url || !/^https?:\/\//i.test(url)) return;
    push({ type: "navigate", url });
  }

  // Page-load navigation: fires in the new page after a link click, form
  // submit, redirect, or typed URL. This is the reliable record (the old
  // page's context is destroyed during navigation, so click-time writes
  // can be lost). Dedupe in push() handles start-page and link duplicates.
  // The final landing navigate is converted to expect_url by popup Stop.
  recordNavigate(location.href);

  // SPA navigation (no page load).
  for (const method of ["pushState", "replaceState"]) {
    const original = history[method];
    history[method] = function (...args) {
      const result = original.apply(this, args);
      recordNavigate(location.href);
      return result;
    };
  }
  window.addEventListener("popstate", () => recordNavigate(location.href));
  window.addEventListener("hashchange", () => recordNavigate(location.href));

  const INTERACTIVE = "a[href], button, input, select, textarea, label, summary, " +
    "[role='button'], [role='link'], [role='menuitem'], [role='tab'], [onclick]";

  document.addEventListener("click", (e) => {
    const target = e.target;
    if (!target || target.nodeType !== 1) return;
    const el = target.closest ? target.closest(INTERACTIVE) : null;
    if (!el) return; // junk click: html/body/font/div/span/... containers
    const tag = el.tagName.toLowerCase();

    if (tag === "input" && el.type === "password") {
      push({ type: "fill", selector: css(el), value: "${env:FUSEN_PASS}" });
      return;
    }
    // Clicking into a field is not a step; the fill/select/check follows.
    if (tag === "textarea" || tag === "select" ||
        (tag === "input" && !["submit", "button", "image", "checkbox", "radio"].includes(el.type))) {
      return;
    }
    if (tag === "a") {
      const href = el.href || "";
      const samePageHash = href.split("#")[0] === location.href.split("#")[0];
      if (/^https?:\/\//i.test(href) && !samePageHash && isTop &&
          !e.metaKey && !e.ctrlKey && !e.shiftKey && el.target !== "_blank" &&
          !el.hasAttribute("download")) {
        // Prefer navigate over a fragile link selector; page-load listener
        // records the same URL and dedupe keeps exactly one step.
        recordNavigate(href);
        return;
      }
      if (samePageHash || !/^https?:\/\//i.test(href)) {
        if (el.id || el.className) push({ type: "click", selector: css(el) });
        return;
      }
      // Cross-frame link: selector click, not a top-level navigate.
      push({ type: "click", selector: css(el) });
      return;
    }
    push({ type: "click", selector: css(el) });
  }, true);

  document.addEventListener("input", (e) => {
    const el = e.target;
    if (!el || !el.tagName) return;
    const tag = el.tagName.toLowerCase();
    if (tag === "input" && el.type === "password") {
      push({ type: "fill", selector: css(el), value: "${env:FUSEN_PASS}" });
    } else if (tag === "input" || tag === "textarea") {
      push({ type: "fill", selector: css(el), value: el.value });
    }
  }, true);

  document.addEventListener("change", (e) => {
    const el = e.target;
    if (!el || !el.tagName) return;
    const tag = el.tagName.toLowerCase();
    if (tag === "select") {
      push({ type: "select", selector: css(el), value: el.value });
    } else if (tag === "input" && (el.type === "checkbox" || el.type === "radio")) {
      push({ type: "check", selector: css(el) });
    }
  }, true);

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Enter" || !e.target || !e.target.tagName) return;
    const tag = e.target.tagName.toLowerCase();
    if (["input", "textarea", "select", "button", "a"].includes(tag)) {
      push({ type: "press", selector: css(e.target), key: "Enter" });
    }
  }, true);
})();
