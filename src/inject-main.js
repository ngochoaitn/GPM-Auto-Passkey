// Chay trong MAIN world cua trang. Ghi de WebAuthn API de chan va tu xu ly passkey.
(function () {
  if (window.__vauthInstalled) return;
  window.__vauthInstalled = true;

  // ---- base64url helpers ----
  const enc = (buf) => {
    const b = new Uint8Array(buf);
    let s = "";
    for (let i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const dec = (str) => {
    str = String(str).replace(/-/g, "+").replace(/_/g, "/");
    const pad = str.length % 4;
    if (pad) str += "=".repeat(4 - pad);
    const bin = atob(str);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  };
  const toBuf = (str) => dec(str).buffer;
  const bufOf = (v) => {
    // v co the la ArrayBuffer hoac TypedArray
    if (v instanceof ArrayBuffer) return v;
    if (ArrayBuffer.isView(v)) return v.buffer.slice(v.byteOffset, v.byteOffset + v.byteLength);
    return v;
  };
  const encBuf = (v) => enc(bufOf(v));

  // ---- cau noi toi background thong qua bridge (ISOLATED world) ----
  const pending = new Map();
  let seq = 0;
  const rid = () => ++seq + "-" + Math.random().toString(36).slice(2);

  window.addEventListener("message", (ev) => {
    if (ev.source !== window) return;
    const d = ev.data;
    if (!d || d.__vauth !== "content") return;
    const p = pending.get(d.id);
    if (!p) return;
    pending.delete(d.id);
    if (d.ok) p.resolve(d.result);
    else p.reject(d.error || { name: "NotAllowedError", message: "failed" });
  });

  function call(kind, request) {
    return new Promise((resolve, reject) => {
      const id = rid();
      pending.set(id, { resolve, reject });
      window.postMessage({ __vauth: "page", id, kind, request }, location.origin);
    });
  }

  const origCreate = navigator.credentials.create.bind(navigator.credentials);
  const origGet = navigator.credentials.get.bind(navigator.credentials);

  async function create(options) {
    if (!options || !options.publicKey) return origCreate(options);
    if (options.signal && options.signal.aborted)
      throw new DOMException("The operation was aborted.", "AbortError");
    const pk = options.publicKey;
    const req = {
      rpId: pk.rp && pk.rp.id,
      rpName: pk.rp && pk.rp.name,
      userId: encBuf(pk.user.id),
      userName: pk.user && pk.user.name,
      userDisplayName: pk.user && pk.user.displayName,
      challenge: encBuf(pk.challenge),
      pubKeyCredParams: (pk.pubKeyCredParams || []).map((p) => ({ type: p.type, alg: p.alg })),
      excludeCredentials: (pk.excludeCredentials || []).map((c) => encBuf(c.id)),
      residentKey: pk.authenticatorSelection && pk.authenticatorSelection.residentKey,
      requireResidentKey: pk.authenticatorSelection && pk.authenticatorSelection.requireResidentKey,
      userVerification: pk.authenticatorSelection && pk.authenticatorSelection.userVerification,
      attestation: pk.attestation,
      extensions: { credProps: !!(pk.extensions && pk.extensions.credProps) },
      origin: location.origin,
    };

    let r;
    try {
      r = await call("create", req);
    } catch (e) {
      throw new DOMException(e.message || "Not allowed", e.name || "NotAllowedError");
    }
    if (r && r.passthrough) return origCreate(options); // domain khong thuoc pham vi filter

    const response = Object.setPrototypeOf(
      {
        attestationObject: toBuf(r.attestationObject),
        clientDataJSON: toBuf(r.clientDataJSON),
        getAuthenticatorData: () => toBuf(r.authenticatorData),
        getPublicKey: () => (r.publicKey ? toBuf(r.publicKey) : null),
        getPublicKeyAlgorithm: () => r.publicKeyAlgorithm,
        getTransports: () => r.transports || [],
      },
      AuthenticatorAttestationResponse.prototype
    );

    const cred = Object.setPrototypeOf(
      {
        id: r.credentialId,
        rawId: toBuf(r.credentialId),
        type: "public-key",
        authenticatorAttachment: "platform",
        response,
        getClientExtensionResults: () =>
          r.extensions && r.extensions.credProps ? { credProps: r.extensions.credProps } : {},
        toJSON: () => ({
          id: r.credentialId,
          rawId: r.credentialId,
          type: "public-key",
          authenticatorAttachment: "platform",
          response: {
            attestationObject: r.attestationObject,
            clientDataJSON: r.clientDataJSON,
            authenticatorData: r.authenticatorData,
            publicKey: r.publicKey,
            publicKeyAlgorithm: r.publicKeyAlgorithm,
            transports: r.transports || [],
          },
          clientExtensionResults: {},
        }),
      },
      PublicKeyCredential.prototype
    );
    return cred;
  }

  async function get(options) {
    if (!options || !options.publicKey) return origGet(options);
    if (options.signal && options.signal.aborted)
      throw new DOMException("The operation was aborted.", "AbortError");
    const pk = options.publicKey;
    const req = {
      rpId: pk.rpId,
      challenge: encBuf(pk.challenge),
      allowCredentials: (pk.allowCredentials || []).map((c) => encBuf(c.id)),
      userVerification: pk.userVerification,
      origin: location.origin,
    };

    let r;
    try {
      r = await call("get", req);
    } catch (e) {
      throw new DOMException(e.message || "Not allowed", e.name || "NotAllowedError");
    }
    if (r && r.passthrough) return origGet(options); // domain khong thuoc pham vi filter

    const response = Object.setPrototypeOf(
      {
        clientDataJSON: toBuf(r.clientDataJSON),
        authenticatorData: toBuf(r.authenticatorData),
        signature: toBuf(r.signature),
        userHandle: r.userHandle ? toBuf(r.userHandle) : null,
      },
      AuthenticatorAssertionResponse.prototype
    );

    const cred = Object.setPrototypeOf(
      {
        id: r.credentialId,
        rawId: toBuf(r.credentialId),
        type: "public-key",
        authenticatorAttachment: "platform",
        response,
        getClientExtensionResults: () => ({}),
        toJSON: () => ({
          id: r.credentialId,
          rawId: r.credentialId,
          type: "public-key",
          authenticatorAttachment: "platform",
          response: {
            clientDataJSON: r.clientDataJSON,
            authenticatorData: r.authenticatorData,
            signature: r.signature,
            userHandle: r.userHandle || null,
          },
          clientExtensionResults: {},
        }),
      },
      PublicKeyCredential.prototype
    );
    return cred;
  }

  // Ghi de cac phuong thuc
  try {
    navigator.credentials.create = create;
    navigator.credentials.get = get;
  } catch (e) {
    Object.defineProperty(navigator.credentials, "create", { value: create, configurable: true, writable: true });
    Object.defineProperty(navigator.credentials, "get", { value: get, configurable: true, writable: true });
  }

  // Bao voi trang la co platform authenticator + conditional UI
  try {
    if (window.PublicKeyCredential) {
      PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = () => Promise.resolve(true);
      PublicKeyCredential.isConditionalMediationAvailable = () => Promise.resolve(true);
    }
  } catch (e) {}
})();
