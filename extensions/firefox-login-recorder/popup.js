function status(text) { document.getElementById("status").textContent = text; }
function refresh() {
  browser.storage.local.get({ recording: false, steps: [] }).then((d) => {
    status(`${d.recording ? "Recording" : "Idle"} — ${d.steps.length} step(s)`);
  });
}
document.getElementById("start").onclick = () => {
  browser.storage.local.set({ recording: true, steps: [] }).then(refresh);
};
document.getElementById("stop").onclick = () => {
  browser.storage.local.set({ recording: false }).then(refresh);
};
document.getElementById("clear").onclick = () => {
  browser.storage.local.set({ steps: [] }).then(refresh);
};
document.getElementById("copy").onclick = () => {
  browser.storage.local.get({ steps: [] }).then(async (d) => {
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
