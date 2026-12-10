// Chay trong ISOLATED world. Cau noi giua MAIN world (trang) va background service worker.
(function () {
  window.addEventListener("message", (ev) => {
    if (ev.source !== window) return;
    const d = ev.data;
    if (!d || d.__vauth !== "page") return;
    const { id, kind, request } = d;

    let done = false;
    const reply = (msg) => {
      if (done) return;
      done = true;
      window.postMessage(Object.assign({ __vauth: "content", id }, msg), location.origin);
    };

    try {
      chrome.runtime.sendMessage({ type: "vauth-" + kind, request }, (resp) => {
        if (chrome.runtime.lastError) {
          reply({ ok: false, error: { name: "NotAllowedError", message: chrome.runtime.lastError.message } });
          return;
        }
        if (resp && resp.ok) reply({ ok: true, result: resp.result });
        else reply({ ok: false, error: (resp && resp.error) || { name: "NotAllowedError", message: "failed" } });
      });
    } catch (e) {
      reply({ ok: false, error: { name: "NotAllowedError", message: String(e && e.message) } });
    }
  });
})();
