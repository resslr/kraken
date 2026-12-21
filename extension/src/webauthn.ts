// Runs in the page's own world, so it is as untrusted as the page. It only
// forwards passkey requests; the worker decides, using the origin Chrome reports.
(() => {
  type PasskeyAsk = import("./messages.js").PasskeyAsk;
  type PasskeyReply = import("./messages.js").PasskeyReply;
  type Registration = import("./messages.js").Registration;
  type Assertion = import("./messages.js").Assertion;

  const container = navigator.credentials;
  if (!container || typeof PublicKeyCredential === "undefined") return;
  const native = { create: container.create.bind(container), get: container.get.bind(container) };

  const encode = (src: BufferSource): string => {
    const bytes = src instanceof ArrayBuffer ? new Uint8Array(src) : new Uint8Array(src.buffer, src.byteOffset, src.byteLength);
    let s = "";
    for (const b of bytes) s += String.fromCharCode(b);
    return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
  };
  const decode = (s: string): ArrayBuffer =>
    Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0)).buffer;

  function ask(request: PasskeyAsk, signal?: AbortSignal | null): Promise<PasskeyReply> {
    return new Promise((resolve, reject) => {
      signal?.throwIfAborted();
      const { port1, port2 } = new MessageChannel();
      port1.onmessage = (e) => resolve(e.data as PasskeyReply);
      signal?.addEventListener("abort", () => { port1.postMessage("cancel"); reject(signal.reason); }, { once: true });
      window.postMessage({ krakenPasskey: request }, location.origin, [port2]);
    });
  }

  const fail = (name: string) =>
    new DOMException(name === "InvalidStateError" ? "A passkey already exists for this account." : "The request was not allowed.", name);
  const define = <T extends object>(proto: T, props: Record<string, unknown>): T =>
    Object.defineProperties(Object.create(proto), Object.fromEntries(
      Object.entries(props).map(([k, value]) => [k, { value, enumerable: true }]))) as T;

  function credential(id: string, response: object, json: object, extensions: object): PublicKeyCredential {
    return define(PublicKeyCredential.prototype, {
      id, rawId: decode(id), type: "public-key", authenticatorAttachment: "platform", response,
      getClientExtensionResults: () => extensions,
      toJSON: () => ({ id, rawId: id, type: "public-key", authenticatorAttachment: "platform", response: json, clientExtensionResults: extensions }),
    });
  }

  function registered(r: Registration, extensions: object): PublicKeyCredential {
    const transports = ["internal"];
    return credential(r.credential_id, define(AuthenticatorAttestationResponse.prototype, {
      clientDataJSON: decode(r.client_data), attestationObject: decode(r.attestation_object),
      getAuthenticatorData: () => decode(r.authenticator_data), getPublicKey: () => decode(r.public_key),
      getPublicKeyAlgorithm: () => -7, getTransports: () => transports,
    }), {
      clientDataJSON: r.client_data, attestationObject: r.attestation_object, authenticatorData: r.authenticator_data,
      publicKey: r.public_key, publicKeyAlgorithm: -7, transports,
    }, extensions);
  }

  function asserted(a: Assertion): PublicKeyCredential {
    return credential(a.credential_id, define(AuthenticatorAssertionResponse.prototype, {
      clientDataJSON: decode(a.client_data), authenticatorData: decode(a.authenticator_data),
      signature: decode(a.signature), userHandle: a.user_id ? decode(a.user_id) : null,
    }), {
      clientDataJSON: a.client_data, authenticatorData: a.authenticator_data, signature: a.signature, userHandle: a.user_id || undefined,
    }, {});
  }

  container.create = async (options) => {
    const pk = options?.publicKey;
    const es256 = !pk?.pubKeyCredParams?.length || pk.pubKeyCredParams.some((p) => p.alg === -7);
    if (!pk || !es256 || pk.authenticatorSelection?.authenticatorAttachment === "cross-platform") return native.create(options);
    const reply = await ask({
      kind: "create", challenge: encode(pk.challenge), rpId: pk.rp.id, userId: encode(pk.user.id), userName: pk.user.name,
      verify: pk.authenticatorSelection?.userVerification === "required", credentials: (pk.excludeCredentials ?? []).map((c) => encode(c.id)),
    }, options.signal);
    if ("error" in reply) throw fail(reply.error);
    if (!("registration" in reply)) return native.create(options);
    return registered(reply.registration, pk.extensions?.credProps ? { credProps: { rk: true } } : {});
  };

  container.get = async (options) => {
    const pk = options?.publicKey;
    // "conditional" is the browser's own autofill list, which extensions cannot join.
    if (!pk || options.mediation === "conditional") return native.get(options);
    const reply = await ask({
      kind: "get", challenge: encode(pk.challenge), rpId: pk.rpId,
      verify: pk.userVerification === "required", credentials: (pk.allowCredentials ?? []).map((c) => encode(c.id)),
    }, options.signal);
    if ("error" in reply) throw fail(reply.error);
    return "assertion" in reply ? asserted(reply.assertion) : native.get(options);
  };

  // Sites hide passkey sign-up when the device has no built-in authenticator. Kraken is one.
  PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async () => true;
})();
