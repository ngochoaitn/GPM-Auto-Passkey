// Background service worker: virtual authenticator (sinh khoa, ky, luu tru theo rpId).
// Nhan yeu cau WebAuthn qua chrome.webAuthenticationProxy: KHONG chen script vao trang.
// Luu y: chrome.storage.local tu dong tach biet theo tung profile trinh duyet (GPMLogin),
// nen moi profile co kho passkey rieng ma khong can xu ly them.

// ---------- base64url ----------
function b64uEncode(bytes) {
  const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let s = "";
  for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}
function b64uDecode(str) {
  str = String(str).replace(/-/g, "+").replace(/_/g, "/");
  const pad = str.length % 4;
  if (pad) str += "=".repeat(4 - pad);
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

// ---------- utils ----------
function concatBytes(arrays) {
  let len = 0;
  for (const a of arrays) len += a.length;
  const out = new Uint8Array(len);
  let o = 0;
  for (const a of arrays) {
    out.set(a, o);
    o += a.length;
  }
  return out;
}
function u32be(n) {
  return new Uint8Array([(n >>> 24) & 0xff, (n >>> 16) & 0xff, (n >>> 8) & 0xff, n & 0xff]);
}
function u16be(n) {
  return new Uint8Array([(n >> 8) & 0xff, n & 0xff]);
}
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
function mkErr(name, message) {
  const e = new Error(message || name);
  e.name = name;
  return e;
}

// ---------- CBOR encoder (du dung cho COSE key + attestationObject) ----------
function cborHead(major, n) {
  if (n < 24) return new Uint8Array([(major << 5) | n]);
  if (n < 0x100) return new Uint8Array([(major << 5) | 24, n]);
  if (n < 0x10000) return new Uint8Array([(major << 5) | 25, (n >> 8) & 0xff, n & 0xff]);
  return new Uint8Array([(major << 5) | 26, (n >>> 24) & 0xff, (n >> 16) & 0xff, (n >> 8) & 0xff, n & 0xff]);
}
function cborInt(value) {
  if (value >= 0) return cborHead(0, value);
  return cborHead(1, -value - 1);
}
function cborBytes(bytes) {
  return concatBytes([cborHead(2, bytes.length), bytes]);
}
function cborText(str) {
  const b = new TextEncoder().encode(str);
  return concatBytes([cborHead(3, b.length), b]);
}
function cborMap(pairs) {
  const parts = [cborHead(5, pairs.length)];
  for (const [k, v] of pairs) {
    parts.push(k);
    parts.push(v);
  }
  return concatBytes(parts);
}

// ---------- COSE keys ----------
function coseEC2(x, y) {
  return cborMap([
    [cborInt(1), cborInt(2)], // kty: EC2
    [cborInt(3), cborInt(-7)], // alg: ES256
    [cborInt(-1), cborInt(1)], // crv: P-256
    [cborInt(-2), cborBytes(x)],
    [cborInt(-3), cborBytes(y)],
  ]);
}
function coseRSA(n, e) {
  return cborMap([
    [cborInt(1), cborInt(3)], // kty: RSA
    [cborInt(3), cborInt(-257)], // alg: RS256
    [cborInt(-1), cborBytes(n)],
    [cborInt(-2), cborBytes(e)],
  ]);
}

// ---------- ECDSA raw (r||s) -> DER ----------
function derInt(bytes) {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  let b = bytes.slice(i);
  if (b[0] & 0x80) b = concatBytes([new Uint8Array([0]), b]);
  return concatBytes([new Uint8Array([0x02, b.length]), b]);
}
function rawSigToDer(raw) {
  const r = derInt(raw.slice(0, 32));
  const s = derInt(raw.slice(32, 64));
  return concatBytes([new Uint8Array([0x30, r.length + s.length]), r, s]);
}

// ---------- authenticatorData ----------
const AAGUID = new Uint8Array(16); // toan 0

async function buildAuthData(rpId, flags, signCount, attCredData) {
  const rpIdHash = await sha256(new TextEncoder().encode(rpId));
  const parts = [rpIdHash, new Uint8Array([flags]), u32be(signCount)];
  if (attCredData) parts.push(attCredData);
  return concatBytes(parts);
}
function buildClientData(type, challengeB64u, origin, crossOrigin = false) {
  return new TextEncoder().encode(
    JSON.stringify({ type, challenge: challengeB64u, origin, crossOrigin: !!crossOrigin })
  );
}

// ---------- storage ----------
async function getCreds() {
  const { credentials = [] } = await chrome.storage.local.get("credentials");
  return credentials;
}
async function setCreds(list) {
  await chrome.storage.local.set({ credentials: list });
}

// ---------- domain filter (ket hop file JSON + storage/UI) ----------
// File config/domains.json: cho anh em automation sua truc tiep truoc khi load ext.
// Storage (domainFilter): cau hinh qua giao dien trang automation.
// Gop: domains = union(file, storage); mode = storage.mode neu co, khong thi file.mode, mac dinh "off".
let _fileFilterCache = null;
function normalizeFilter(cfg) {
  if (!cfg || typeof cfg !== "object") return { mode: null, domains: [] };
  let mode = cfg.mode;
  if (mode !== "off" && mode !== "allowlist" && mode !== "blocklist") mode = mode == null ? null : "off";
  const domains = Array.isArray(cfg.domains)
    ? cfg.domains.map((d) => String(d).trim().toLowerCase().replace(/^\*\./, "")).filter(Boolean)
    : [];
  return { mode, domains };
}
async function getFileFilter() {
  if (_fileFilterCache) return _fileFilterCache;
  try {
    const res = await fetch(chrome.runtime.getURL("config/domains.json"));
    _fileFilterCache = normalizeFilter(await res.json());
  } catch (e) {
    _fileFilterCache = { mode: null, domains: [] };
  }
  return _fileFilterCache;
}
async function getStorageFilter() {
  const { domainFilter } = await chrome.storage.local.get("domainFilter");
  return domainFilter ? normalizeFilter(domainFilter) : null;
}
async function getEffectiveFilter() {
  const f = await getFileFilter();
  const s = await getStorageFilter();
  const set = new Set([...(f.domains || []), ...((s && s.domains) || [])]);
  let mode = "off";
  if (s && s.mode) mode = s.mode;
  else if (f.mode) mode = f.mode;
  return { mode, domains: [...set] };
}
function hostMatches(host, entry) {
  if (!entry) return false;
  return host === entry || host.endsWith("." + entry);
}
async function shouldIntercept(origin, rpId) {
  const host = String(rpIdFromOrigin(origin)).toLowerCase();
  const rp = String(rpId || "").toLowerCase();
  const { mode, domains } = await getEffectiveFilter();
  if (mode === "off") return true; // ap dung cho tat ca (mac dinh)
  const inList = domains.some((d) => hostMatches(host, d) || hostMatches(rp, d));
  if (mode === "allowlist") return inList;
  if (mode === "blocklist") return !inList;
  return true;
}
// File chi doc luc load; xoa cache khi co the (khong bat buoc).
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.domainFilter) {
    /* storage doc m/moi lan nen khong can cache */
  }
});

// ---------- key gen / sign ----------
function pickAlg(pubKeyCredParams) {
  const algs = (pubKeyCredParams || []).map((p) => p.alg);
  if (algs.length === 0) return -7;
  if (algs.includes(-7)) return -7; // ES256 uu tien
  if (algs.includes(-257)) return -257; // RS256
  return -7; // fallback
}

async function genKey(alg) {
  if (alg === -257) {
    const kp = await crypto.subtle.generateKey(
      { name: "RSASSA-PKCS1-v1_5", modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: "SHA-256" },
      true,
      ["sign", "verify"]
    );
    const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
    const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
    const cose = coseRSA(b64uDecode(jwk.n), b64uDecode(jwk.e));
    return { jwk, spki, cose };
  }
  // ES256
  const kp = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await crypto.subtle.exportKey("jwk", kp.privateKey);
  const spki = new Uint8Array(await crypto.subtle.exportKey("spki", kp.publicKey));
  const cose = coseEC2(b64uDecode(jwk.x), b64uDecode(jwk.y));
  return { jwk, spki, cose };
}

async function signData(alg, jwk, data) {
  if (alg === -257) {
    const key = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["sign"]
    );
    return new Uint8Array(await crypto.subtle.sign({ name: "RSASSA-PKCS1-v1_5" }, key, data));
  }
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, data));
  return rawSigToDer(raw); // WebAuthn yeu cau DER cho ES256
}

// ---------- handlers ----------
// Yeu cau den tu chrome.webAuthenticationProxy (trinh duyet chuyen sang), khong
// con chen script vao trang. requestDetailsJson la PublicKeyCredentialCreationOptionsJSON /
// PublicKeyCredentialRequestOptionsJSON (cac truong binary da la base64url). Origin cua
// trang nam o extensions.remoteDesktopClientOverride.
function rpIdFromOrigin(origin) {
  try {
    return new URL(origin).hostname;
  } catch (e) {
    return origin;
  }
}
function callerOf(opts) {
  const o = (opts.extensions && opts.extensions.remoteDesktopClientOverride) || {};
  return { origin: o.origin || "", crossOrigin: o.sameOriginWithAncestors === false };
}

async function handleCreate(opts) {
  const { origin, crossOrigin } = callerOf(opts);
  const rpId = (opts.rp && opts.rp.id) || rpIdFromOrigin(origin);
  if (!(await shouldIntercept(origin, rpId)))
    throw mkErr("NotAllowedError", "Domain khong thuoc pham vi filter");

  // excludeCredentials: neu da co passkey trung id cho rp nay thi bao InvalidStateError
  const exclude = new Set((opts.excludeCredentials || []).map((c) => c.id));
  if (exclude.size && (await getCreds()).some((c) => c.rpId === rpId && exclude.has(c.id)))
    throw mkErr("InvalidStateError", "Passkey da ton tai cho " + rpId);

  const alg = pickAlg(opts.pubKeyCredParams);
  const { jwk, spki, cose } = await genKey(alg);

  const credId = crypto.getRandomValues(new Uint8Array(32));
  const attCredData = concatBytes([AAGUID, u16be(credId.length), credId, cose]);

  const signCount = 0;
  const flags = 0x01 | 0x04 | 0x40; // UP | UV | AT
  const authData = await buildAuthData(rpId, flags, signCount, attCredData);
  const clientData = buildClientData("webauthn.create", opts.challenge, origin, crossOrigin);

  const attestationObject = cborMap([
    [cborText("fmt"), cborText("none")],
    [cborText("attStmt"), cborMap([])],
    [cborText("authData"), cborBytes(authData)],
  ]);

  const user = opts.user || {};
  const list = await getCreds();
  list.push({
    id: b64uEncode(credId),
    rpId,
    rpName: (opts.rp && opts.rp.name) || rpId,
    alg,
    jwk,
    userHandle: user.id || null,
    userName: user.name || user.displayName || "",
    signCount,
    createdAt: Date.now(),
  });
  await setCreds(list);

  const clientExtensionResults = {};
  if (opts.extensions && opts.extensions.credProps) clientExtensionResults.credProps = { rk: true };
  const id = b64uEncode(credId);
  return {
    id,
    rawId: id,
    type: "public-key",
    authenticatorAttachment: "platform",
    response: {
      clientDataJSON: b64uEncode(clientData),
      attestationObject: b64uEncode(attestationObject),
      authenticatorData: b64uEncode(authData),
      publicKey: b64uEncode(spki),
      publicKeyAlgorithm: alg,
      transports: ["internal"],
    },
    clientExtensionResults,
  };
}

async function handleGet(opts) {
  const { origin, crossOrigin } = callerOf(opts);
  const rpId = opts.rpId || rpIdFromOrigin(origin);
  if (!(await shouldIntercept(origin, rpId)))
    throw mkErr("NotAllowedError", "Domain khong thuoc pham vi filter");
  let creds = (await getCreds()).filter((c) => c.rpId === rpId);
  const allowList = (opts.allowCredentials || []).map((c) => c.id);
  if (allowList.length) {
    const allow = new Set(allowList);
    creds = creds.filter((c) => allow.has(c.id));
  }
  if (creds.length === 0) {
    throw mkErr("NotAllowedError", "Khong tim thay passkey cho " + rpId);
  }
  // chon cai moi nhat
  creds.sort((a, b) => (b.createdAt || 0) - (a.createdAt || 0));
  const cred = creds[0];

  const newCount = (cred.signCount || 0) + 1;
  const flags = 0x01 | 0x04; // UP | UV
  const authData = await buildAuthData(rpId, flags, newCount, null);
  const clientData = buildClientData("webauthn.get", opts.challenge, origin, crossOrigin);
  const clientDataHash = await sha256(clientData);
  const signature = await signData(cred.alg, cred.jwk, concatBytes([authData, clientDataHash]));

  const all = await getCreds();
  const idx = all.findIndex((c) => c.id === cred.id && c.rpId === cred.rpId);
  if (idx >= 0) {
    all[idx].signCount = newCount;
    await setCreds(all);
  }

  const response = {
    clientDataJSON: b64uEncode(clientData),
    authenticatorData: b64uEncode(authData),
    signature: b64uEncode(signature),
  };
  if (cred.userHandle) response.userHandle = cred.userHandle;
  return {
    id: cred.id,
    rawId: cred.id,
    type: "public-key",
    authenticatorAttachment: "platform",
    response,
    clientExtensionResults: {},
  };
}

// ---------- popup handlers ----------
async function listCreds() {
  return (await getCreds()).map((c) => ({
    id: c.id,
    rpId: c.rpId,
    rpName: c.rpName,
    userName: c.userName,
    alg: c.alg,
    signCount: c.signCount,
    createdAt: c.createdAt,
  }));
}
async function deleteCred(id) {
  const list = (await getCreds()).filter((c) => c.id !== id);
  await setCreds(list);
  return true;
}
async function clearCreds() {
  await setCreds([]);
  return true;
}
async function importCreds(data) {
  if (!Array.isArray(data)) throw mkErr("DataError", "Du lieu import khong hop le");
  await setCreds(data);
  return data.length;
}

// ---------- router ----------
chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    try {
      let result;
      switch (msg && msg.type) {
        case "vauth-list":
          result = await listCreds();
          break;
        case "vauth-delete":
          result = await deleteCred(msg.id);
          break;
        case "vauth-clear":
          result = await clearCreds();
          break;
        case "vauth-export":
          result = await getCreds();
          break;
        case "vauth-import":
          result = await importCreds(msg.data);
          break;
        case "vauth-filter-get":
          result = {
            file: await getFileFilter(),
            storage: await getStorageFilter(),
            effective: await getEffectiveFilter(),
          };
          break;
        case "vauth-filter-set":
          if (msg.config == null) await chrome.storage.local.remove("domainFilter");
          else await chrome.storage.local.set({ domainFilter: normalizeFilter(msg.config) });
          result = await getEffectiveFilter();
          break;
        default:
          throw mkErr("NotSupportedError", "unknown message");
      }
      sendResponse({ ok: true, result });
    } catch (e) {
      sendResponse({ ok: false, error: { name: e.name || "NotAllowedError", message: e.message || String(e) } });
    }
  })();
  return true; // async
});

// ---------- webAuthenticationProxy ----------
// Trinh duyet chuyen WebAuthn cua trang sang day; navigator.credentials trong trang
// van la ham goc. Listener phai dang ky o top-level de service worker duoc danh thuc.
// Luu y: khi da attach, MOI domain deu di qua extension (khong passthrough ve
// authenticator goc duoc); domain ngoai filter se nhan NotAllowedError.
const wap = chrome.webAuthenticationProxy;

function errDetails(e) {
  return { name: (e && e.name) || "NotAllowedError", message: (e && e.message) || String(e) };
}

wap.onCreateRequest.addListener(async ({ requestId, requestDetailsJson }) => {
  try {
    const resp = await handleCreate(JSON.parse(requestDetailsJson));
    await wap.completeCreateRequest({ requestId, responseJson: JSON.stringify(resp) });
  } catch (e) {
    await wap.completeCreateRequest({ requestId, error: errDetails(e) }).catch(() => {});
  }
});

wap.onGetRequest.addListener(async ({ requestId, requestDetailsJson }) => {
  try {
    const resp = await handleGet(JSON.parse(requestDetailsJson));
    await wap.completeGetRequest({ requestId, responseJson: JSON.stringify(resp) });
  } catch (e) {
    await wap.completeGetRequest({ requestId, error: errDetails(e) }).catch(() => {});
  }
});

// isUserVerifyingPlatformAuthenticatorAvailable(): bao co platform authenticator.
wap.onIsUvpaaRequest.addListener(({ requestId }) => {
  wap.completeIsUvpaaRequest({ requestId, isUvpaa: true }).catch(() => {});
});

wap.onRequestCanceled.addListener(() => {
  /* khong co trang thai can don */
});

async function attachProxy() {
  try {
    const err = await wap.attach();
    if (err) console.warn("[vauth] attach:", err); // vd: extension khac dang attach
  } catch (e) {
    console.warn("[vauth] attach failed:", e);
  }
}
attachProxy();
chrome.runtime.onStartup.addListener(attachProxy);
chrome.runtime.onInstalled.addListener(attachProxy);
