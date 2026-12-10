const $ = (id) => document.getElementById(id);

function send(msg) {
  return new Promise((resolve, reject) => {
    chrome.runtime.sendMessage(msg, (resp) => {
      if (chrome.runtime.lastError) return reject(new Error(chrome.runtime.lastError.message));
      if (resp && resp.ok) resolve(resp.result);
      else reject(new Error((resp && resp.error && resp.error.message) || "failed"));
    });
  });
}

function setStatus(el, text, isErr) {
  el.textContent = text;
  el.className = "status" + (isErr ? " err" : "");
  if (text) setTimeout(() => { if (el.textContent === text) el.textContent = ""; }, 4000);
}

async function copyText(text) {
  try {
    await navigator.clipboard.writeText(text);
    return true;
  } catch (e) {
    const ta = document.createElement("textarea");
    ta.value = text;
    document.body.appendChild(ta);
    ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch (_) {}
    ta.remove();
    return ok;
  }
}

// ---------- Passkeys ----------
$("exp-passkeys-btn").onclick = async () => {
  const data = await send({ type: "vauth-export" });
  $("exp-passkeys").value = JSON.stringify(data, null, 2);
  setStatus($("passkeys-status"), "Đã tải " + data.length + " passkey.");
};
$("exp-copy").onclick = async () => {
  const ok = await copyText($("exp-passkeys").value);
  setStatus($("passkeys-status"), ok ? "Đã copy." : "Copy thất bại.", !ok);
};
$("imp-passkeys-btn").onclick = async () => {
  const text = $("imp-passkeys").value.trim();
  if (!text) return setStatus($("passkeys-status"), "Ô import đang trống.", true);
  try {
    const data = JSON.parse(text);
    const n = await send({ type: "vauth-import", data });
    setStatus($("passkeys-status"), "Đã import " + n + " passkey.");
  } catch (e) {
    setStatus($("passkeys-status"), "Lỗi import: " + e.message, true);
  }
};

// ---------- Domain filter ----------
function renderFilter(res) {
  const st = res.storage;
  $("filter-mode").value = (st && st.mode) || (res.file && res.file.mode) || "off";
  $("filter-domains").value = st && st.domains ? st.domains.join("\n") : "";
  const eff = res.effective;
  $("filter-effective").innerHTML =
    '<b>mode:</b> <span class="pill">' + eff.mode + "</span><br><b>domains (" +
    eff.domains.length + "):</b> " + (eff.domains.length ? eff.domains.join(", ") : "(trống → tất cả)");
  const f = res.file || { mode: null, domains: [] };
  $("filter-file").textContent = "mode: " + (f.mode || "(none)") + " · domains: " +
    (f.domains && f.domains.length ? f.domains.join(", ") : "(trống)");
}
async function loadFilter() {
  renderFilter(await send({ type: "vauth-filter-get" }));
}
$("filter-save").onclick = async () => {
  const mode = $("filter-mode").value;
  const domains = $("filter-domains").value.split(/[\s,]+/).map((s) => s.trim()).filter(Boolean);
  try {
    await send({ type: "vauth-filter-set", config: { mode, domains } });
    await loadFilter();
    setStatus($("filter-status"), "Đã lưu cấu hình filter.");
  } catch (e) {
    setStatus($("filter-status"), "Lỗi: " + e.message, true);
  }
};
$("filter-reset").onclick = async () => {
  await send({ type: "vauth-filter-set", config: null });
  await loadFilter();
  setStatus($("filter-status"), "Đã xóa cấu hình UI (chỉ còn file).");
};

// ---------- XPath cheatsheet ----------
const XPATH_ELEMENTS = [
  ["Ô Export passkey (đọc value)", "exp-passkeys"],
  ["Nút 'Tải danh sách' export", "exp-passkeys-btn"],
  ["Ô Import passkey (set value)", "imp-passkeys"],
  ["Nút 'Import'", "imp-passkeys-btn"],
  ["Select chế độ filter", "filter-mode"],
  ["Ô danh sách domain filter", "filter-domains"],
  ["Nút 'Lưu cấu hình' filter", "filter-save"],
  ["Nút 'Xóa cấu hình UI'", "filter-reset"],
];
function renderXPaths() {
  const body = $("xpath-body");
  body.innerHTML = "";
  for (const [desc, id] of XPATH_ELEMENTS) {
    const xp = "//*[@id='" + id + "']";
    const tr = document.createElement("tr");
    const btn = document.createElement("button");
    btn.className = "ghost";
    btn.textContent = "Copy";
    btn.onclick = async () => {
      const ok = await copyText(xp);
      btn.textContent = ok ? "✓" : "x";
      setTimeout(() => (btn.textContent = "Copy"), 1200);
    };
    const tdDesc = document.createElement("td"); tdDesc.textContent = desc;
    const tdId = document.createElement("td"); tdId.className = "mono"; tdId.textContent = id;
    const tdXp = document.createElement("td"); tdXp.className = "xp"; tdXp.textContent = xp;
    const tdBtn = document.createElement("td"); tdBtn.appendChild(btn);
    tr.append(tdDesc, tdId, tdXp, tdBtn);
    body.appendChild(tr);
  }
}

// ---------- hover -> toast copy XPath ----------
function setupHoverCopy() {
  const toast = document.createElement("div");
  toast.className = "xp-toast";
  toast.innerHTML =
    '<div class="t-desc"></div><div class="t-xp"></div>' +
    '<button class="ghost t-copy" type="button">Copy XPath</button>';
  document.body.appendChild(toast);
  const tDesc = toast.querySelector(".t-desc");
  const tXp = toast.querySelector(".t-xp");
  const tCopy = toast.querySelector(".t-copy");

  let hideTimer = null;
  let current = null;
  const clearHide = () => { if (hideTimer) { clearTimeout(hideTimer); hideTimer = null; } };
  const scheduleHide = () => {
    clearHide();
    hideTimer = setTimeout(() => {
      toast.style.display = "none";
      if (current) { current.classList.remove("xp-target-hi"); current = null; }
    }, 200); // tre 200ms de khong bi hut chuot
  };
  const show = (el, desc, xp) => {
    clearHide();
    if (current && current !== el) current.classList.remove("xp-target-hi");
    current = el;
    el.classList.add("xp-target-hi");
    tDesc.textContent = desc;
    tXp.textContent = xp;
    tCopy.dataset.xp = xp;
    tCopy.textContent = "Copy XPath";
    toast.style.display = "block";
    const r = el.getBoundingClientRect();
    toast.style.top = r.bottom + window.scrollY + 6 + "px";
    toast.style.left = r.left + window.scrollX + "px";
    requestAnimationFrame(() => {
      const maxLeft = window.scrollX + document.documentElement.clientWidth - toast.offsetWidth - 8;
      const left = r.left + window.scrollX;
      if (left > maxLeft) toast.style.left = Math.max(8, maxLeft) + "px";
    });
  };

  toast.addEventListener("mouseenter", clearHide); // vao toast thi giu lai
  toast.addEventListener("mouseleave", scheduleHide);
  tCopy.onclick = async () => {
    const ok = await copyText(tCopy.dataset.xp || "");
    tCopy.textContent = ok ? "✓ Đã copy" : "Copy lỗi";
    setTimeout(() => (tCopy.textContent = "Copy XPath"), 1200);
  };

  for (const [desc, id] of XPATH_ELEMENTS) {
    const el = document.getElementById(id);
    if (!el) continue;
    const xp = "//*[@id='" + id + "']";
    el.addEventListener("mouseenter", () => show(el, desc, xp));
    el.addEventListener("mouseleave", scheduleHide);
  }
}

// extension id + url (co dinh nho "key" trong manifest)
$("ext-id").textContent = chrome.runtime.id;
$("ext-url").textContent = chrome.runtime.getURL("options.html");

// init
loadFilter().catch((e) => setStatus($("filter-status"), "Lỗi tải filter: " + e.message, true));
renderXPaths();
setupHoverCopy();
