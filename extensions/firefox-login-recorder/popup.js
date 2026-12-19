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
  // Record where login landed as the mandatory success check.
  chrome.tabs.query({ active: true, currentWindow: true }, (tabs) => {
    const url = tabs && tabs[0] && tabs[0].url;
    chrome.storage.local.get({ steps: [] }, (d) => {
      const steps = d.steps || [];
      const last = steps[steps.length - 1];
      if (url && /^https?:/.test(url) && (!last || last.type !== "expect_url")) {
        let path = url;
        try { path = new URL(url).pathname; } catch (e) { /* keep full URL */ }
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
