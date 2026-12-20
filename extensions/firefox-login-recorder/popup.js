function status(text) { document.getElementById("status").textContent = text; }
function refresh() {
  chrome.storage.local.get({ recording: false, steps: [] }, (d) => {
    status(`${d.recording ? "Recording" : "Idle"} — ${d.steps.length} step(s)`);
  });
}
document.getElementById("start").onclick = () => {
  // Record the start URL automatically as the first navigate step.
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const url = tabs && tabs[0] && tabs[0].url;
    const steps = url && /^https?:/.test(url) ? [{ type: "navigate", url }] : [];
    chrome.storage.local.set({ recording: true, steps }, refresh);
  });
};
document.getElementById("stop").onclick = () => {
  // Record where login landed as the mandatory success check. The landing
  // page-load also recorded a navigate to that URL; drop that trailing
  // navigate so expect_url is the single final step (replay must assert
  // arrival, not navigate there directly and bypass the login).
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const url = tabs && tabs[0] && tabs[0].url;
    chrome.storage.local.get({ steps: [] }, (d) => {
      let steps = Array.isArray(d.steps) ? d.steps : [];
      // Safety cleanup: junk bare-container clicks, duplicate navigates.
      steps = steps.filter((s) =>
        !(s.type === "click" && ["html", "body", "font"].includes(s.selector)));
      steps = steps.filter((s, i) =>
        !(s.type === "navigate" && i > 0 &&
          steps[i - 1].type === "navigate" && steps[i - 1].url === s.url));
      const last = steps[steps.length - 1];
      if (url && /^https?:/.test(url) && (!last || last.type !== "expect_url")) {
        let path = url;
        try { path = new URL(url).pathname; } catch (e) { /* keep full URL */ }
        const tail = steps[steps.length - 1];
        if (tail && tail.type === "navigate") {
          let tailPath = tail.url;
          try { tailPath = new URL(tail.url).pathname; } catch (e) { /* keep */ }
          if (tailPath === path) steps.pop();
        }
        steps.push({ type: "expect_url", url: path });
      }
      chrome.storage.local.set({ recording: false, steps }, refresh);
    });
  });
};
document.getElementById("clear").onclick = () => {
  chrome.storage.local.set({ steps: [] }, refresh);
};
document.getElementById("copy").onclick = () => {
  chrome.storage.local.get({ steps: [] }, async (d) => {
    const text = JSON.stringify(d.steps, null, 2);
    try {
      await navigator.clipboard.writeText(text);
      status(`Copied ${d.steps.length} step(s) to clipboard`);
    } catch (e) {
      status("Clipboard failed — select steps manually");
    }
  });
};
refresh();
