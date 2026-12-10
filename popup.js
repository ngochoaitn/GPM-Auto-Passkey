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

function fmtDate(ts) {
  if (!ts) return "";
  try {
    return new Date(ts).toLocaleString();
  } catch (e) {
    return "";
  }
}
function algName(a) {
  if (a === -7) return "ES256";
  if (a === -257) return "RS256";
  return String(a);
}

async function render() {
  const list = await send({ type: "vauth-list" });
  $("count").textContent = "(" + list.length + ")";
  const box = $("list");
  if (!list.length) {
    box.innerHTML = '<div class="empty">Chưa có passkey nào. Vào một website và tạo passkey, nó sẽ xuất hiện ở đây.</div>';
    return;
  }
  box.innerHTML = "";
  list
    .sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0))
    .forEach((c) => {
      const el = document.createElement("div");
      el.className = "item";
      const row = document.createElement("div");
      row.className = "row";
      const info = document.createElement("div");
      info.innerHTML =
        '<div class="rp">' +
        (c.rpId || "") +
        "</div>" +
        '<div class="meta">' +
        (c.userName ? "user: " + c.userName + " · " : "") +
        algName(c.alg) +
        " · signCount " +
        (c.signCount || 0) +
        "<br>" +
        fmtDate(c.createdAt) +
        "<br>id: " +
        c.id +
        "</div>";
      const del = document.createElement("button");
      del.className = "danger";
      del.textContent = "Xóa";
      del.onclick = async () => {
        await send({ type: "vauth-delete", id: c.id });
        render();
      };
      row.appendChild(info);
      row.appendChild(del);
      el.appendChild(row);
      box.appendChild(el);
    });
}

$("refresh").onclick = render;

$("options").onclick = () => chrome.runtime.openOptionsPage();

async function renderFilterInfo() {
  try {
    const { effective } = await send({ type: "vauth-filter-get" });
    const el = $("filterInfo");
    if (effective.mode === "off") el.textContent = "Filter: off — áp dụng cho tất cả domain.";
    else el.textContent = "Filter: " + effective.mode + " · " + effective.domains.length + " domain.";
  } catch (e) {}
}

$("clear").onclick = async () => {
  if (!confirm("Xóa toàn bộ passkey đã lưu?")) return;
  await send({ type: "vauth-clear" });
  render();
};

$("export").onclick = async () => {
  const data = await send({ type: "vauth-export" });
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = "passkeys-export.json";
  a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
};

$("importBtn").onclick = async () => {
  const ta = $("imp");
  if (ta.style.display !== "block") {
    ta.style.display = "block";
    ta.focus();
    return;
  }
  const text = ta.value.trim();
  if (!text) {
    ta.style.display = "none";
    return;
  }
  try {
    const data = JSON.parse(text);
    const n = await send({ type: "vauth-import", data });
    alert("Đã import " + n + " passkey.");
    ta.value = "";
    ta.style.display = "none";
    render();
  } catch (e) {
    alert("Lỗi import: " + e.message);
  }
};

render();
renderFilterInfo();
