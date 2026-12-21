// Runs only to clear the clipboard: the service worker has no clipboard access.
document.addEventListener("copy", (e) => {
  e.clipboardData?.setData("text/plain", "");
  e.preventDefault();
});
// execCommand fires the copy event only when something is selected.
const area = document.createElement("textarea");
area.value = " ";
document.body.append(area);
area.select();
document.execCommand("copy");
void chrome.runtime.sendMessage({ type: "clipboardCleared" });
