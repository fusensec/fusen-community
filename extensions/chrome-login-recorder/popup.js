function status(text) { document.getElementById("status").textContent = text; }
function refresh() {
  chrome.storage.local.get({ recording: false, steps: [] }, (d) => {
    status(`${d.recording ? "Recording" : "Idle"} — ${d.steps.length} step(s)`);
  });
}
document.getElementById("start").onclick = () => {
  chrome.storage.local.set({ recording: true, steps: [] }, refresh);
};
document.getElementById("stop").onclick = () => {
  chrome.storage.local.set({ recording: false }, refresh);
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
