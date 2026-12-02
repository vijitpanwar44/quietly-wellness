// node_modules/jose/dist/webapi/lib/buffer_utils.js
var encoder = new TextEncoder();
var decoder = new TextDecoder();
var strictDecoder = new TextDecoder("utf-8", { fatal: true });
var UINT32_RANGE = 2 ** 32;
function concat(...buffers) {
  const size = buffers.reduce((acc, { length }) => acc + length, 0), buf = new Uint8Array(size);
  let i = 0;
  for (const buffer of buffers)
    buf.set(buffer, i), i += buffer.length;
  return buf;
}
var NON_ASCII = /[^\x00-\x7f]/;
function encode(string) {
  if (typeof string == "string" && string.length >= 128) {
    if (NON_ASCII.test(string))
      throw new TypeError("non-ASCII string encountered in encode()");
    return encoder.encode(string);
  }
  const bytes = new Uint8Array(string.length);
  for (let i = 0; i < string.length; i++) {
    const code = string.charCodeAt(i);
    if (code > 127)
      throw new TypeError("non-ASCII string encountered in encode()");
    bytes[i] = code;
  }
  return bytes;
}
function decodeBase64(encoded, url = false) {
  if (Uint8Array.fromBase64)
    return Uint8Array.fromBase64(encoded, { alphabet: url ? "base64url" : "base64" });
  if (url) {
    if (encoded.includes("+") || encoded.includes("/"))
      throw new TypeError("Invalid base64url");
    encoded = encoded.replace(/-/g, "+").replace(/_/g, "/");
  }
  const binary = atob(encoded), bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++)
    bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// node_modules/jose/dist/webapi/util/errors.js
var JOSEError = class extends Error {
  static code = "ERR_JOSE_GENERIC";
  code = "ERR_JOSE_GENERIC";
  constructor(message2, options) {
    super(message2, options), this.name = this.constructor.name, Error.captureStackTrace?.(this, this.constructor);
  }
};
var JWTClaimValidationFailed = class extends JOSEError {
  static code = "ERR_JWT_CLAIM_VALIDATION_FAILED";
  code = "ERR_JWT_CLAIM_VALIDATION_FAILED";
  claim;
  reason;
  payload;
  constructor(message2, payload, claim = "unspecified", reason = "unspecified") {
    super(message2, { cause: { claim, reason, payload } }), this.claim = claim, this.reason = reason, this.payload = payload;
  }
};
var JWTExpired = class extends JOSEError {
  static code = "ERR_JWT_EXPIRED";
  code = "ERR_JWT_EXPIRED";
  claim;
  reason;
  payload;
  constructor(message2, payload, claim = "unspecified", reason = "unspecified") {
    super(message2, { cause: { claim, reason, payload } }), this.claim = claim, this.reason = reason, this.payload = payload;
  }
};
var JOSEAlgNotAllowed = class extends JOSEError {
  static code = "ERR_JOSE_ALG_NOT_ALLOWED";
  code = "ERR_JOSE_ALG_NOT_ALLOWED";
};
var JOSENotSupported = class extends JOSEError {
  static code = "ERR_JOSE_NOT_SUPPORTED";
  code = "ERR_JOSE_NOT_SUPPORTED";
};
var JWSInvalid = class extends JOSEError {
  static code = "ERR_JWS_INVALID";
  code = "ERR_JWS_INVALID";
};
var JWTInvalid = class extends JOSEError {
  static code = "ERR_JWT_INVALID";
  code = "ERR_JWT_INVALID";
};
var JWKSInvalid = class extends JOSEError {
  static code = "ERR_JWKS_INVALID";
  code = "ERR_JWKS_INVALID";
};
var JWKSNoMatchingKey = class extends JOSEError {
  static code = "ERR_JWKS_NO_MATCHING_KEY";
  code = "ERR_JWKS_NO_MATCHING_KEY";
  constructor(message2 = "no applicable key found in the JSON Web Key Set", options) {
    super(message2, options);
  }
};
var JWKSMultipleMatchingKeys = class extends JOSEError {
  [Symbol.asyncIterator] = async function* () {
  };
  static code = "ERR_JWKS_MULTIPLE_MATCHING_KEYS";
  code = "ERR_JWKS_MULTIPLE_MATCHING_KEYS";
  constructor(message2 = "multiple matching keys found in the JSON Web Key Set", options) {
    super(message2, options);
  }
};
var JWKSTimeout = class extends JOSEError {
  static code = "ERR_JWKS_TIMEOUT";
  code = "ERR_JWKS_TIMEOUT";
  constructor(message2 = "request timed out", options) {
    super(message2, options);
  }
};
var JWSSignatureVerificationFailed = class extends JOSEError {
  static code = "ERR_JWS_SIGNATURE_VERIFICATION_FAILED";
  code = "ERR_JWS_SIGNATURE_VERIFICATION_FAILED";
  constructor(message2 = "signature verification failed", options) {
    super(message2, options);
  }
};

// node_modules/jose/dist/webapi/util/base64url.js
var invalid = "The input to be decoded is not correctly encoded.";
function decode(input) {
  try {
    return decodeBase64(typeof input == "string" ? input : decoder.decode(input), true);
  } catch (cause) {
    throw new TypeError(invalid, { cause });
  }
}

// node_modules/jose/dist/webapi/lib/validate.js
function isObject(input) {
  if (typeof input != "object" || input === null || Object.prototype.toString.call(input) !== "[object Object]")
    return false;
  const prototype = Object.getPrototypeOf(input);
  return prototype === null || Object.getPrototypeOf(prototype) === null;
}
function isJwkSet(input) {
  return isObject(input) && Array.isArray(input.keys) && Array.from(input.keys).every(isObject);
}
function isDisjoint(...headers2) {
  const parameters = /* @__PURE__ */ new Set();
  for (const header of headers2)
    if (header)
      for (const parameter of Object.keys(header)) {
        if (parameters.has(parameter))
          return false;
        parameters.add(parameter);
      }
  return true;
}
function decodeBase64url(value, label, ErrorClass) {
  try {
    return decode(value);
  } catch (cause) {
    throw new ErrorClass(`Failed to base64url decode the ${label}`, { cause });
  }
}
function encodeAsciiMember(value, label, ErrorClass) {
  try {
    return encode(value);
  } catch (cause) {
    throw new ErrorClass(`The ${label} is not a valid base64url string`, { cause });
  }
}
function parseJoseHeader(encodedProtectedHeader, ErrorClass, message2) {
  let parsed;
  try {
    parsed = JSON.parse(strictDecoder.decode(decode(encodedProtectedHeader)));
  } catch (cause) {
    throw new ErrorClass(message2, { cause });
  }
  if (!isObject(parsed))
    throw new ErrorClass(message2);
  return parsed;
}
var JWS_RECOGNIZED = { __proto__: null, b64: true };
function validateAlgorithms(option, algorithms) {
  if (algorithms !== void 0 && (!Array.isArray(algorithms) || algorithms.some((s) => typeof s != "string")))
    throw new TypeError(`"${option}" option must be an array of strings`);
  return algorithms === void 0 ? void 0 : new Set(algorithms);
}
function validateCrit(Err, recognizedDefault, recognizedOption, protectedHeader, joseHeader) {
  if (joseHeader.crit !== void 0 && protectedHeader?.crit === void 0)
    throw new Err('"crit" (Critical) Header Parameter MUST be integrity protected');
  if (!protectedHeader || protectedHeader.crit === void 0)
    return [];
  if (!Array.isArray(protectedHeader.crit) || protectedHeader.crit.length === 0 || protectedHeader.crit.some((input) => typeof input != "string" || input.length === 0))
    throw new Err('"crit" (Critical) Header Parameter MUST be an array of non-empty strings when present');
  const recognized = recognizedOption === void 0 ? recognizedDefault : { __proto__: null, ...recognizedOption, ...recognizedDefault };
  for (const parameter of protectedHeader.crit) {
    if (!(parameter in recognized))
      throw new JOSENotSupported(`Extension Header Parameter "${parameter}" is not recognized`);
    if (!Object.hasOwn(joseHeader, parameter) || joseHeader[parameter] === void 0)
      throw new Err(`Extension Header Parameter "${parameter}" is missing`);
    if (recognized[parameter] && (!Object.hasOwn(protectedHeader, parameter) || protectedHeader[parameter] === void 0))
      throw new Err(`Extension Header Parameter "${parameter}" MUST be integrity protected`);
  }
  return protectedHeader.crit;
}
function validateB64(protectedHeader, extensions) {
  if (extensions.includes("b64")) {
    const b64 = protectedHeader.b64;
    if (typeof b64 != "boolean")
      throw new JWSInvalid('The "b64" (base64url-encode payload) Header Parameter must be a boolean');
    return b64;
  }
  return true;
}

// node_modules/jose/dist/webapi/lib/key.js
var tag = (key) => key[Symbol.toStringTag];
var jwkMatchesOp = (entry, key, usage) => {
  const { alg } = entry;
  if (key.use !== void 0) {
    const expected = usage === "sign" || usage === "verify" ? "sig" : "enc";
    if (key.use !== expected)
      throw new TypeError(`Invalid key for this operation, its "use" must be "${expected}" when present`);
  }
  if (key.kty === "AKP" && key.alg === void 0)
    throw new TypeError('missing "alg" (Algorithm) Parameter value');
  if (key.alg !== void 0 && key.alg !== alg)
    throw new TypeError(`Invalid key for this operation, its "alg" must be "${alg}" when present`);
  if (Array.isArray(key.key_ops)) {
    const expectedKeyOp = usage === "encrypt" || usage === "decrypt" ? entry.ops?.[usage === "encrypt" ? 0 : 1] : usage;
    if (expectedKeyOp && !key.key_ops.includes(expectedKeyOp))
      throw new TypeError(`Invalid key for this operation, its "key_ops" must include "${expectedKeyOp}" when present`);
  }
};
async function prepareKey(entry, key, usage) {
  const { alg, secret } = entry, requiresPrivateKey = usage === "decrypt" || usage === "sign";
  if (secret && key instanceof Uint8Array)
    return key;
  let normalized, keyObject;
  if (isObject(key)) {
    if (normalized = normalizeJwk(key), typeof normalized.kty != "string")
      throw invalidKeyType(alg, key, secret);
    if (!(secret ? normalized.kty === "oct" && typeof normalized.k == "string" : normalized.kty !== "oct" && (requiresPrivateKey ? normalized.kty === "AKP" && typeof normalized.priv == "string" || typeof normalized.d == "string" : normalized.d === void 0 && normalized.priv === void 0)))
      throw new TypeError(secret ? 'JSON Web Key for symmetric algorithms must have JWK "kty" (Key Type) equal to "oct" and the JWK "k" (Key Value) present' : `JSON Web Key for this operation must be a ${requiresPrivateKey ? "private" : "public"} JWK`);
    if (jwkMatchesOp(entry, normalized, usage), normalized.kty === "oct")
      return decode(normalized.k);
    if (!Object.isFrozen(key)) {
      const { key_ops } = key;
      Array.isArray(key_ops) && Object.freeze(key_ops), Object.freeze(key);
    }
  } else {
    if (!isKeyLike(key))
      throw invalidKeyType(alg, key, secret);
    const expectedType = secret ? "secret" : requiresPrivateKey ? "private" : "public";
    if (key.type !== expectedType && (secret || ["secret", "public", "private"].includes(key.type)))
      throw new TypeError(`${tag(key)} instances must be of type "${expectedType}" for the ${alg} algorithm`);
    if (isCryptoKey(key))
      return key;
    if (keyObject = key, keyObject.type === "secret")
      return keyObject.export();
  }
  cache ||= /* @__PURE__ */ new WeakMap();
  const cacheKey = key;
  let cached = cache.get(cacheKey);
  if (cached?.[alg])
    return cached[alg];
  if (cached || cache.set(cacheKey, cached = {}), keyObject && typeof keyObject.toCryptoKey == "function") {
    const isPublic = keyObject.type === "public", crv = nist[keyObject.asymmetricKeyDetails?.namedCurve], params = entry.resolve?.({ crv, asymmetricKeyType: keyObject.asymmetricKeyType }) ?? entry.subtle;
    return cached[alg] = keyObject.toCryptoKey(params, isPublic, entry.usages[isPublic ? 0 : 1]);
  }
  return normalized ??= keyObject.export({ format: "jwk" }), normalized.alg = alg, cached[alg] = await jwkToKey(entry, normalized);
}
var cache;
var nist = {
  __proto__: null,
  prime256v1: "P-256",
  secp384r1: "P-384",
  secp521r1: "P-521"
};
var isCryptoKey = (key) => {
  if (key?.[Symbol.toStringTag] === "CryptoKey")
    return true;
  try {
    return key instanceof CryptoKey;
  } catch {
    return false;
  }
};
var isKeyObject = (key) => key?.[Symbol.toStringTag] === "KeyObject";
var isKeyLike = (key) => isCryptoKey(key) || isKeyObject(key);
function message(msg, actual, ...types) {
  if (types.length > 2) {
    const last = types.pop();
    msg += `one of type ${types.join(", ")}, or ${last}.`;
  } else types.length === 2 ? msg += `one of type ${types[0]} or ${types[1]}.` : msg += `of type ${types[0]}.`;
  return actual == null ? msg += ` Received ${actual}` : typeof actual == "function" && actual.name ? msg += ` Received function ${actual.name}` : typeof actual == "object" && actual != null && actual.constructor?.name && (msg += ` Received an instance of ${actual.constructor.name}`), msg;
}
function invalidKeyType(alg, actual, secret) {
  const types = ["CryptoKey", "KeyObject", "JSON Web Key"];
  return secret && types.push("Uint8Array"), new TypeError(message(`Key for the ${alg} algorithm must be `, actual, ...types));
}
var unusable = (name, prop = "algorithm.name") => new TypeError(`CryptoKey does not support this operation, its ${prop} must be ${name}`);
function checkUsage(key, usage) {
  if (usage && !key.usages.includes(usage))
    throw new TypeError(`CryptoKey does not support this operation, its usages must include ${usage}.`);
}
function checkModulusLength(alg, key) {
  const { modulusLength } = key.algorithm;
  if (typeof modulusLength != "number" || modulusLength < 2048)
    throw new TypeError(`${alg} requires key modulusLength to be 2048 bits or larger`);
}
function checkCryptoKey(key, expected, usage) {
  const algorithm = key.algorithm;
  if (algorithm.name !== expected.name)
    throw unusable(expected.name);
  if (expected.hash && algorithm.hash?.name !== expected.hash)
    throw unusable(expected.hash, "algorithm.hash");
  if (expected.namedCurve && algorithm.namedCurve !== expected.namedCurve)
    throw unusable(expected.namedCurve, "algorithm.namedCurve");
  if (expected.length !== void 0 && algorithm.length !== expected.length)
    throw unusable(expected.length, "algorithm.length");
  checkUsage(key, usage);
}
function snapshotJwk(jwk) {
  return { __proto__: null, ...jwk };
}
function normalizeJwk(jwk) {
  const normalized = snapshotJwk(jwk);
  if (normalized.ext !== void 0 && typeof normalized.ext != "boolean")
    throw new TypeError('"ext" (Extractable) Parameter must be a boolean');
  if (normalized.key_ops !== void 0) {
    const value = normalized.key_ops, keyOps = Array.isArray(value) ? [...value] : void 0;
    if (!keyOps || keyOps.some((operation) => typeof operation != "string") || new Set(keyOps).size !== keyOps.length)
      throw new TypeError('"key_ops" (Key Operations) Parameter must be an array of unique strings');
    normalized.key_ops = keyOps;
  }
  return normalized;
}
async function jwkToKey(entry, jwk, extractable) {
  if (!entry.kty.includes(jwk.kty))
    throw new JOSENotSupported('Invalid or unsupported JWK "alg" (Algorithm) Parameter value');
  const algorithm = entry.resolve?.({ kty: jwk.kty, crv: jwk.crv }) ?? entry.subtle, isPrivate = !!(jwk.d || jwk.priv), keyData = { ...jwk, ext: extractable ?? jwk.ext };
  return keyData.kty !== "AKP" && delete keyData.alg, delete keyData.use, crypto.subtle.importKey("jwk", keyData, algorithm, keyData.ext ?? !isPrivate, jwk.key_ops ?? entry.usages[isPrivate ? 1 : 0]);
}
async function rawKey(key, expected, usage, extractable = false) {
  return key instanceof Uint8Array && (key = await crypto.subtle.importKey("raw", key, expected, extractable, [usage])), checkCryptoKey(key, expected, usage), key;
}

// node_modules/jose/dist/webapi/lib/key_descriptor.js
function table(entries) {
  const out = { __proto__: null };
  for (const alg in entries)
    out[alg] = { ...entries[alg], alg };
  return out;
}

// node_modules/jose/dist/webapi/lib/jws_algorithms.js
var sig = [["verify"], ["sign"]];
function hmac(bits) {
  const subtle = { name: "HMAC", hash: `SHA-${bits}` };
  return { kty: ["oct"], secret: true, subtle, signing: subtle, usages: sig };
}
function rsa(bits, saltLength) {
  const subtle = { name: saltLength ? "RSA-PSS" : "RSASSA-PKCS1-v1_5", hash: `SHA-${bits}` };
  return {
    kty: ["RSA"],
    subtle,
    signing: saltLength ? { ...subtle, saltLength } : subtle,
    usages: sig,
    minRsaBits: 2048
  };
}
function ecdsa(crv, bits) {
  return {
    kty: ["EC"],
    crv,
    subtle: { name: "ECDSA", namedCurve: crv },
    signing: { name: "ECDSA", hash: `SHA-${bits}` },
    usages: sig
  };
}
function eddsa() {
  const subtle = { name: "Ed25519" };
  return {
    kty: ["OKP"],
    crv: "Ed25519",
    subtle,
    signing: subtle,
    usages: sig
  };
}
function mldsa(parameterSet) {
  const subtle = { name: `ML-DSA-${parameterSet}` };
  return {
    kty: ["AKP"],
    subtle,
    signing: subtle,
    usages: sig
  };
}
var JWS = table({
  HS256: hmac(256),
  HS384: hmac(384),
  HS512: hmac(512),
  RS256: rsa(256),
  RS384: rsa(384),
  RS512: rsa(512),
  PS256: rsa(256, 32),
  PS384: rsa(384, 48),
  PS512: rsa(512, 64),
  ES256: ecdsa("P-256", 256),
  ES384: ecdsa("P-384", 384),
  ES512: ecdsa("P-521", 512),
  EdDSA: eddsa(),
  Ed25519: eddsa(),
  "ML-DSA-44": mldsa(44),
  "ML-DSA-65": mldsa(65),
  "ML-DSA-87": mldsa(87)
});
function jwsAlgorithm(alg) {
  const entry = typeof alg == "string" ? JWS[alg] : void 0;
  if (!entry)
    throw new JOSENotSupported(`alg ${alg} is not supported either by JOSE or your javascript runtime`);
  return entry;
}

// node_modules/jose/dist/webapi/lib/jws_verify.js
function prepareVerify(options) {
  return [options && validateAlgorithms("algorithms", options.algorithms), options?.crit];
}
function parseProtectedHeader(encodedProtectedHeader) {
  return encodedProtectedHeader === void 0 ? {} : parseJoseHeader(encodedProtectedHeader, JWSInvalid, "JWS Protected Header is invalid");
}
function encodeCompactUnencodedPayload(payload) {
  try {
    return encode(payload);
  } catch (cause) {
    throw new JWSInvalid("JWS Compact Serialization payload must use only ASCII characters", {
      cause
    });
  }
}
async function verifySignature(jws, shared, key, encodeUnencodedPayload, parsedProtected) {
  const { protected: encodedProtectedHeader, header, payload: inputPayload } = jws, protectedHeader = parsedProtected ?? parseProtectedHeader(encodedProtectedHeader);
  if (!isDisjoint(protectedHeader, header))
    throw new JWSInvalid("JWS Protected and JWS Unprotected Header Parameter names must be disjoint");
  const joseHeader = { ...protectedHeader, ...header }, b64 = validateB64(protectedHeader, validateCrit(JWSInvalid, JWS_RECOGNIZED, shared[1], protectedHeader, joseHeader)), { alg } = joseHeader;
  if (typeof alg != "string" || !alg)
    throw new JWSInvalid('JWS "alg" (Algorithm) Header Parameter missing or invalid');
  if (shared[0] && !shared[0].has(alg))
    throw new JOSEAlgNotAllowed('"alg" (Algorithm) Header Parameter value not allowed');
  if (b64) {
    if (typeof inputPayload != "string")
      throw new JWSInvalid("JWS Payload must be a string");
  } else if (typeof inputPayload != "string" && !(inputPayload instanceof Uint8Array))
    throw new JWSInvalid("JWS Payload must be a string or an Uint8Array instance");
  const signingPayload = b64 || typeof inputPayload != "string" ? inputPayload : encodeUnencodedPayload(inputPayload);
  let resolvedKey = false;
  typeof key == "function" && (key = await key(protectedHeader, jws), resolvedKey = true);
  const entry = jwsAlgorithm(alg), signingInput = concat(encodedProtectedHeader !== void 0 ? encode(encodedProtectedHeader) : new Uint8Array(), encode("."), typeof signingPayload == "string" ? shared[2] ??= encodeAsciiMember(signingPayload, "payload", JWSInvalid) : signingPayload), signature = decodeBase64url(jws.signature, "signature", JWSInvalid), verificationKey = await prepareKey(entry, key, "verify"), cryptoKey = await rawKey(verificationKey, entry.subtle, "verify");
  entry.minRsaBits && checkModulusLength(entry.alg, cryptoKey);
  let verified = false;
  try {
    verified = await crypto.subtle.verify(entry.signing, cryptoKey, signature, signingInput);
  } catch (cause) {
    throw new JWSSignatureVerificationFailed(void 0, { cause });
  }
  if (!verified)
    throw new JWSSignatureVerificationFailed();
  const result = { payload: typeof signingPayload == "string" ? decodeBase64url(signingPayload, "payload", JWSInvalid) : signingPayload };
  return encodedProtectedHeader !== void 0 && (result.protectedHeader = protectedHeader), header !== void 0 && (result.unprotectedHeader = header), resolvedKey ? [{ ...result, key: verificationKey }, b64] : [result, b64];
}
async function verifyCompact(jws, shared, key) {
  if (jws instanceof Uint8Array && (jws = decoder.decode(jws)), typeof jws != "string")
    throw new JWSInvalid("Compact JWS must be a string or Uint8Array");
  const { 0: protectedHeader, 1: payload, 2: signature, length } = jws.split(".");
  if (length !== 3)
    throw new JWSInvalid("Invalid Compact JWS");
  return verifySignature({ payload, protected: protectedHeader, signature }, shared, key, encodeCompactUnencodedPayload);
}

// node_modules/jose/dist/webapi/lib/jwt_claims_set.js
var epoch = (date) => Math.floor(date.getTime() / 1e3);
var multipliers = {
  s: 1,
  m: 60,
  h: 3600,
  d: 86400,
  w: 604800,
  y: 31557600
};
var REGEX = /^(\+|\-)? ?(\d+|\d+\.\d+) ?(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w|years?|yrs?|y)(?: (ago|from now))?$/i;
var checkFailed = "check_failed";
function invalidDuration() {
  throw new TypeError("Invalid time period format");
}
function secs(str) {
  typeof str != "string" && invalidDuration();
  const matched = REGEX.exec(str);
  (!matched || matched[4] && matched[1]) && invalidDuration();
  const value = parseFloat(matched[2]), durationSeconds = Math.round(value * multipliers[matched[3][0].toLowerCase()]);
  return Number.isFinite(durationSeconds) || invalidDuration(), matched[1] === "-" || matched[4]?.toLowerCase() === "ago" ? -durationSeconds : durationSeconds;
}
function validateInput(label, input) {
  if (!Number.isFinite(input))
    throw new TypeError(`Invalid ${label} input`);
  return input;
}
var normalizeTyp = (value) => {
  const normalized = value.toLowerCase();
  return value.includes("/") ? normalized : `application/${normalized}`;
};
var checkAudiencePresence = (audPayload, audOption) => {
  if (typeof audOption == "string")
    audOption = [audOption];
  else if (!Array.isArray(audOption))
    return false;
  return typeof audPayload == "string" ? audOption.includes(audPayload) : Array.isArray(audPayload) ? audOption.some((aud) => typeof aud == "string" && audPayload.includes(aud)) : false;
};
function validateNumericDate(claimsSet, claim, required = false) {
  const value = claimsSet[claim];
  if (!(value === void 0 && !required)) {
    if (typeof value != "number")
      throw new JWTClaimValidationFailed(`"${claim}" claim must be a number`, claimsSet, claim, "invalid");
    return value;
  }
}
function unexpectedClaim(claimsSet, claim) {
  throw new JWTClaimValidationFailed(`unexpected "${claim}" claim value`, claimsSet, claim, checkFailed);
}
function validateClaimsSet(protectedHeader, claimsSetBytes, options = {}) {
  let claimsSet;
  try {
    claimsSet = JSON.parse(strictDecoder.decode(claimsSetBytes));
  } catch (cause) {
    throw new JWTInvalid("JWT Claims Set must be a top-level JSON object", { cause });
  }
  if (!isObject(claimsSet))
    throw new JWTInvalid("JWT Claims Set must be a top-level JSON object");
  const { typ } = options;
  if (typ !== void 0 && (typeof protectedHeader.typ != "string" || normalizeTyp(protectedHeader.typ) !== normalizeTyp(typ)))
    throw new JWTClaimValidationFailed('unexpected "typ" JWT header value', claimsSet, "typ", checkFailed);
  const { requiredClaims = [], issuer, subject, audience, maxTokenAge } = options, presenceCheck = [...requiredClaims];
  maxTokenAge !== void 0 && presenceCheck.push("iat"), audience !== void 0 && presenceCheck.push("aud"), subject !== void 0 && presenceCheck.push("sub"), issuer !== void 0 && presenceCheck.push("iss");
  for (const claim of new Set(presenceCheck.reverse()))
    if (!Object.hasOwn(claimsSet, claim))
      throw new JWTClaimValidationFailed(`missing required "${claim}" claim`, claimsSet, claim, "missing");
  issuer !== void 0 && !(Array.isArray(issuer) ? issuer : [issuer]).includes(claimsSet.iss) && unexpectedClaim(claimsSet, "iss"), subject !== void 0 && claimsSet.sub !== subject && unexpectedClaim(claimsSet, "sub"), audience !== void 0 && !checkAudiencePresence(claimsSet.aud, audience) && unexpectedClaim(claimsSet, "aud");
  const { clockTolerance } = options;
  let tolerance = 0;
  if (typeof clockTolerance == "string")
    tolerance = secs(clockTolerance);
  else if (clockTolerance !== void 0) {
    if (typeof clockTolerance != "number")
      throw new TypeError("Invalid clockTolerance option type");
    tolerance = clockTolerance;
  }
  if (validateInput("clockTolerance option", tolerance), tolerance < 0)
    throw new TypeError("Invalid clockTolerance option input");
  const { currentDate } = options, now = validateInput("currentDate option", epoch(currentDate === void 0 ? /* @__PURE__ */ new Date() : currentDate)), iat = validateNumericDate(claimsSet, "iat", maxTokenAge !== void 0), nbf = validateNumericDate(claimsSet, "nbf");
  if (nbf !== void 0 && nbf > now + tolerance)
    throw new JWTClaimValidationFailed('"nbf" claim timestamp check failed', claimsSet, "nbf", checkFailed);
  const exp = validateNumericDate(claimsSet, "exp");
  if (exp !== void 0 && exp <= now - tolerance)
    throw new JWTExpired('"exp" claim timestamp check failed', claimsSet, "exp", checkFailed);
  if (maxTokenAge !== void 0) {
    const age = now - iat, max = validateInput("maxTokenAge option", typeof maxTokenAge == "number" ? maxTokenAge : secs(maxTokenAge));
    if (max < 0)
      throw new TypeError("Invalid maxTokenAge option input");
    if (age - tolerance > max)
      throw new JWTExpired('"iat" claim timestamp check failed (too far in the past)', claimsSet, "iat", checkFailed);
    if (age < -tolerance)
      throw new JWTClaimValidationFailed('"iat" claim timestamp check failed (it should be in the past)', claimsSet, "iat", checkFailed);
  }
  return claimsSet;
}

// node_modules/jose/dist/webapi/jwt/verify.js
async function jwtVerify(jwt, key, options) {
  const [verified, b64] = await verifyCompact(jwt, prepareVerify(options), key);
  if (!b64)
    throw new JWTInvalid("JWTs MUST NOT use unencoded payload");
  const payload = validateClaimsSet(verified.protectedHeader, verified.payload, options);
  return { ...verified, payload };
}

// node_modules/jose/dist/webapi/jwks/local.js
function isUsableJWK(jwk, entry, alg, kid) {
  const { kty, key_ops: keyOps, ext, kid: jwkKid, alg: jwkAlg, use, crv } = jwk;
  return (ext === void 0 || typeof ext == "boolean") && (keyOps === void 0 || Array.isArray(keyOps) && keyOps.every((operation, index) => typeof operation == "string" && keyOps.indexOf(operation) === index) && keyOps.includes("verify")) && entry.kty.includes(kty) && (kid === void 0 || typeof kid == "string" && kid === jwkKid) && (jwkAlg === void 0 ? kty !== "AKP" : alg === jwkAlg) && (use === void 0 || use === "sig") && (!entry.crv || crv === entry.crv);
}
async function importWithAlgCache(cache2, jwk, entry) {
  const cached = cache2.get(jwk) || cache2.set(jwk, {}).get(jwk), { alg } = entry;
  if (cached[alg] === void 0) {
    const pending = jwkToKey(entry, jwk, true).then((key) => {
      if (key.type !== "public")
        throw new JWKSInvalid("JSON Web Key Set members must be public keys");
      return cached[alg] = key, key;
    }).catch((error) => {
      throw cached[alg] === pending && delete cached[alg], error;
    });
    cached[alg] = pending;
  }
  return cached[alg];
}
function createLocalJWKSet(jwks) {
  let snapshot;
  try {
    snapshot = structuredClone(jwks);
  } catch (cause) {
    throw new JWKSInvalid("JSON Web Key Set malformed", { cause });
  }
  if (!isJwkSet(snapshot))
    throw new JWKSInvalid("JSON Web Key Set malformed");
  const metadata = snapshot.keys.map((jwk) => {
    const normalized = snapshotJwk(jwk);
    return Array.isArray(normalized.key_ops) && (normalized.key_ops = [...normalized.key_ops]), normalized;
  }), cached = /* @__PURE__ */ new WeakMap();
  return Object.defineProperty(async (protectedHeader, token) => {
    const { alg, kid } = { ...protectedHeader, ...token?.header }, entry = typeof alg == "string" ? JWS[alg] : void 0;
    if (!entry || entry.secret)
      throw new JOSENotSupported('Unsupported "alg" value for a JSON Web Key Set');
    const candidates = snapshot.keys.filter((_, index) => isUsableJWK(metadata[index], entry, alg, kid)), { 0: jwk, length } = candidates;
    if (!length)
      throw new JWKSNoMatchingKey();
    if (length !== 1) {
      const error = new JWKSMultipleMatchingKeys();
      throw error[Symbol.asyncIterator] = async function* () {
        for (const jwk2 of candidates)
          try {
            yield await importWithAlgCache(cached, jwk2, entry);
          } catch {
          }
      }, error;
    }
    return importWithAlgCache(cached, jwk, entry);
  }, "jwks", {
    value: () => structuredClone(snapshot)
  });
}

// node_modules/jose/dist/webapi/jwks/remote.js
function isCloudflareWorkers() {
  return typeof WebSocketPair < "u" || typeof navigator < "u" && navigator.userAgent === "Cloudflare-Workers" || typeof EdgeRuntime < "u" && EdgeRuntime === "vercel";
}
var USER_AGENT;
(typeof navigator > "u" || !navigator.userAgent?.startsWith?.("Mozilla/5.0 ")) && (USER_AGENT = "jose/v6.2.19");
var customFetch = /* @__PURE__ */ Symbol();
async function fetchJwks(url, headers2, signal, fetchImpl = fetch) {
  const response = await fetchImpl(url, {
    method: "GET",
    signal,
    redirect: "manual",
    headers: headers2
  }).catch((err) => {
    throw err.name === "TimeoutError" ? new JWKSTimeout(void 0, { cause: err }) : err;
  });
  if (response.status !== 200)
    throw new JOSEError("Expected 200 OK from the JSON Web Key Set HTTP response");
  try {
    return await response.json();
  } catch (cause) {
    throw signal.aborted ? new JWKSTimeout(void 0, { cause }) : new JOSEError("Failed to parse the JSON Web Key Set HTTP response as JSON", { cause });
  }
}
var jwksCache = /* @__PURE__ */ Symbol();
function isFreshFor(timestamp, duration) {
  return Number.isFinite(timestamp) && Date.now() < timestamp + duration;
}
function validateDuration(value, fallback, option) {
  if (Number.isNaN(value))
    throw new TypeError(`"${option}" option must not be NaN`);
  if (typeof value == "number" && value < 0)
    throw new TypeError(`"${option}" option must not be negative`);
  return typeof value == "number" ? value : fallback;
}
function createRemoteJWKSet(url, options) {
  if (!(url instanceof URL))
    throw new TypeError("url must be an instance of URL");
  const href = new URL(url.href).href, opts = options ?? {}, timeoutOption = opts.timeoutDuration;
  if (typeof timeoutOption == "number" && (!Number.isInteger(timeoutOption) || timeoutOption < 0))
    throw new TypeError('"timeoutDuration" option must be a non-negative integer');
  const timeoutDuration = typeof timeoutOption == "number" ? timeoutOption : 5e3, cooldownDuration = validateDuration(opts.cooldownDuration, 3e4, "cooldownDuration"), cacheMaxAge = validateDuration(opts.cacheMaxAge, 6e5, "cacheMaxAge"), headers2 = new Headers(opts.headers);
  USER_AGENT && !headers2.has("User-Agent") && headers2.set("User-Agent", USER_AGENT), headers2.has("accept") || headers2.set("accept", "application/json, application/jwk-set+json");
  const fetchImpl = opts[customFetch], cache2 = opts[jwksCache];
  let jwksTimestamp, pendingFetch, reloadSequence = 0, appliedSequence = 0, local;
  if (cache2 && typeof cache2 == "object") {
    const { uat, jwks } = cache2;
    isFreshFor(uat, cacheMaxAge) && isJwkSet(jwks) && (jwksTimestamp = uat, local = createLocalJWKSet(jwks));
  }
  const reload = async () => {
    if (pendingFetch && isCloudflareWorkers() && (pendingFetch = void 0), !pendingFetch) {
      const sequence = ++reloadSequence, current = pendingFetch = fetchJwks(href, headers2, AbortSignal.timeout(timeoutDuration), fetchImpl).then((json) => {
        const next = createLocalJWKSet(json);
        if (sequence <= appliedSequence)
          return;
        local = next;
        const updatedAt = Date.now();
        cache2 && (cache2.uat = updatedAt, cache2.jwks = json), jwksTimestamp = updatedAt, appliedSequence = sequence;
      }).finally(() => {
        pendingFetch === current && (pendingFetch = void 0);
      });
    }
    await pendingFetch;
  };
  return Object.defineProperties(async (protectedHeader, token) => {
    (!local || !isFreshFor(jwksTimestamp, cacheMaxAge)) && await reload();
    try {
      return await local(protectedHeader, token);
    } catch (err) {
      if (err instanceof JWKSNoMatchingKey && !isFreshFor(jwksTimestamp, cooldownDuration))
        return await reload(), local(protectedHeader, token);
      throw err;
    }
  }, {
    coolingDown: {
      get: () => isFreshFor(jwksTimestamp, cooldownDuration),
      enumerable: true
    },
    fresh: {
      get: () => isFreshFor(jwksTimestamp, cacheMaxAge),
      enumerable: true
    },
    reload: {
      value: reload,
      enumerable: true
    },
    reloading: {
      get: () => !!pendingFetch,
      enumerable: true
    },
    jwks: {
      value: () => local?.jwks(),
      enumerable: true
    }
  });
}

// clerk.mjs
var resolvers = /* @__PURE__ */ new Map();
function clerkConfig(env) {
  const key = env.CLERK_PUBLISHABLE_KEY;
  if (!key) return null;
  if (!/^pk_(test|live)_[A-Za-z0-9+/=]+$/.test(key)) throw Error("Invalid Clerk key");
  const decoded = atob(key.split("_")[2]);
  if (!/^[a-z0-9.-]+\$$/i.test(decoded)) throw Error("Invalid Clerk domain");
  return { key, issuer: "https://" + decoded.slice(0, -1) };
}
async function verifiedOwner(token, issuer, origin, resolver) {
  if (!resolver) {
    if (!resolvers.has(issuer)) resolvers.set(issuer, createRemoteJWKSet(new URL(issuer + "/.well-known/jwks.json")));
    resolver = resolvers.get(issuer);
  }
  try {
    const { payload } = await jwtVerify(token, resolver, { issuer, algorithms: ["RS256"], requiredClaims: ["exp", "iat", "sub", "sid", "azp"], clockTolerance: 5 });
    if (payload.azp !== origin || !/^user_[\w-]+$/.test(payload.sub) || typeof payload.sid !== "string" || !payload.sid || payload.sts === "pending") return null;
    return "clerk:" + payload.sub;
  } catch {
    return null;
  }
}
function cookie(request, name) {
  return (request.headers.get("cookie") || "").split(/;\s*/).find((v) => v.startsWith(name + "="))?.slice(name.length + 1);
}
function clerkScript(config) {
  return '<script crossorigin="anonymous" data-clerk-publishable-key="' + config.key + '" src="' + config.issuer + '/npm/@clerk/clerk-js@5/dist/clerk.browser.js"><\/script>';
}
function safeMember(url, fallback) {
  const candidate = new URL(url.searchParams.get("next") || fallback, url.origin);
  return candidate.origin === url.origin && candidate.pathname === "/member" ? candidate.pathname + candidate.search : fallback;
}

// <stdin>
var HOME = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="description" content="Explore private exercises for intimacy and performance anxiety in English and Hindi."><title>Quietly | Intimacy, at ease</title><style>*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:24px}body{margin:0;background:#fbfaf6;color:#253c36;font:16px/1.55 "Segoe UI",Arial,sans-serif}button,input,select{font:inherit}a{color:inherit}button,a.cta{cursor:pointer}button{color:inherit}.wrap,header,.member{width:min(1184px,90%);margin:auto}header{height:80px;display:flex;align-items:center;gap:28px}header a{text-decoration:none}header nav{display:flex;align-items:center;gap:28px}button,.cta{background:none;border:0}.brand{display:inline-flex;align-items:center;gap:9px;margin-right:auto;font:600 33px/1 Georgia;letter-spacing:-2px}.mark{display:inline-block;width:27px;height:27px;background:repeating-radial-gradient(ellipse at 0 100%,transparent 0 3px,#ab6047 4px 6px,transparent 7px 9px);border-radius:2px 100% 2px 4px}.language{border-left:1px solid #d8d9d1;padding-left:18px}.cta,.primary,dialog button.action{border-radius:8px;background:#204b40;color:white;display:inline-flex;align-items:center;justify-content:center;padding:12px 19px;text-decoration:none;font-weight:600}.outline{background:transparent;color:#22483b;border:1px solid #9eafa4}.hero{display:grid;grid-template-columns:1fr 1fr;overflow:hidden;border-radius:24px;background:#e9eee4;min-height:452px}.intro{padding:clamp(28px,4.1vw,65px);align-self:center}.eyebrow{display:block;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.14em;color:#566b5c}.hero h1,h2,h3,.member h1{font-family:Georgia,"Noto Serif Devanagari",serif;font-weight:normal}.hero h1{font-size:clamp(50px,5.3vw,84px);line-height:1.015;letter-spacing:-.055em;margin:19px 0}.hero em{font-weight:normal;color:#6e7053}.intro p{max-width:38ch;margin:0 0 24px}.actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.landscape{background:linear-gradient(0deg,#172c28c9,transparent 53%),url('/mountains.jpg') center/cover;display:flex;align-items:end;padding:27px}.feature{display:flex;align-items:center;text-align:left;gap:14px;width:100%;padding:17px;color:white;background:#24342e91;border:1px solid #ffffff61;border-radius:14px;backdrop-filter:blur(6px)}.feature small,.feature strong{display:block}.playIcon{width:43px;height:43px;display:grid;place-items:center;background:#f7efdc;color:#244538;border-radius:50%;flex-shrink:0}.section{padding:54px 0 0}.section h2,.member h1{font-size:clamp(34px,3.5vw,52px);letter-spacing:-.045em;line-height:1.08;margin:9px 0 20px}.sectionHead{display:flex;align-items:end;justify-content:space-between;gap:16px}.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:17px}.card{display:flex;flex-direction:column;align-items:stretch;text-align:left;padding:0;border:1px solid #d9dcd1;border-radius:15px;overflow:hidden;background:white;transition:transform .18s}.card:hover{transform:translateY(-3px)}.art{height:96px;position:relative;overflow:hidden;background:var(--paper)}.art:after{content:'';position:absolute;inset:-65% -7% -65% 22%;border-radius:50%;background:repeating-radial-gradient(ellipse at 45% 50%,transparent 0 10px,var(--ink) 11px 12px,transparent 13px 18px);transform:rotate(var(--turn))}.art.a{--paper:#e9bb94;--ink:#a96744;--turn:-20deg}.art.b{--paper:#cbdad3;--ink:#689184;--turn:24deg}.art.c{--paper:#e2d9eb;--ink:#9984a4;--turn:-40deg}.card-body{padding:19px}.card h3{font-size:26px;letter-spacing:-.035em;line-height:1.12;margin:8px 0}.card p{margin:0;font-size:15px;color:#52625a}.course{display:grid;grid-template-columns:1fr 1.1fr;gap:7%;background:#203e34;color:#f6f2e6;margin-top:54px;padding:clamp(25px,4vw,58px);border-radius:20px}.course .eyebrow{color:#d2c69f}.course .cta{background:#f3d8ab;color:#25382e}.course details{border-top:1px solid #718278;padding:13px 0}.course summary,details summary{cursor:pointer;font-weight:600}.course li{font-size:15px;margin:3px 0}.faq{max-width:820px}.faq details{border-bottom:1px solid #cbd1c6;padding:14px 0}.foot{margin-top:48px;border-top:1px solid #cbd1c6;padding:24px 0;color:#526258;font-size:14px}.foot p{max-width:78ch}.member{max-width:820px;margin:35px auto 70px}.member article,dialog{background:#fcfbf6;border:1px solid #cbd2c5;border-radius:18px;padding:clamp(20px,4vw,36px)}dialog{width:min(94vw,530px);max-height:90dvh;color:inherit;box-shadow:0 25px 110px #15291f40}dialog::backdrop{background:#192e28b8}dialog h2,.member h2{font-size:33px;letter-spacing:-.035em;line-height:1.12;margin:14px 0}.close{float:right;border:1px solid #c5cec3;border-radius:50%;width:36px;height:36px;font-size:22px}.choices{display:grid;gap:8px;margin:17px 0}.choices button,.row{border:1px solid #cbd4c9;background:#fff;border-radius:9px;padding:11px 15px;text-align:left}.row{display:flex;justify-content:space-between;align-items:center;margin:7px 0;text-decoration:none;gap:14px}.choices button:hover,.row:hover{background:#eaf0e6}.orb{width:95px;height:95px;border-radius:50%;background:radial-gradient(circle at 33% 22%,#eddeac,#7a9a80);margin:33px auto;box-shadow:0 0 0 12px #e0e9dc}.pulse{animation:pulse 10s infinite}@keyframes pulse{0%,100%{transform:scale(.8)}40%{transform:scale(1.15)}}progress{display:block;width:100%;accent-color:#537a5b;height:10px;margin:12px 0 18px}.weak{font-size:14px;color:#506155}.member form{margin:18px 0}.member button{border-radius:8px}.step{font-size:20px;min-height:75px}button:focus-visible,a:focus-visible,summary:focus-visible{outline:3px solid #b7673e;outline-offset:3px}[hidden]{display:none!important}@media(max-width:760px){header{height:66px;gap:12px}header nav{display:none}.brand{font-size:29px}.language{padding:3px 6px;border:0}header .cta{font-size:14px;padding:8px 10px}.hero,.course{grid-template-columns:1fr}.hero h1{font-size:52px}.intro{padding:29px 24px}.landscape{min-height:185px;padding:15px}.cards{grid-template-columns:1fr}.card{display:grid;grid-template-columns:85px 1fr}.art{height:100%;min-height:108px}.card-body{padding:15px}.section{padding-top:36px}.course{margin-top:34px;gap:24px}.sectionHead{display:block}.wrap,header,.member{width:92%}}@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;animation:none!important;transition:none!important}}</style></head><body><header id="nav"></header><main id="main" class="wrap"></main><footer class="wrap foot" id="foot"></footer><dialog id="modal" aria-labelledby="dialogTitle"><button id="close" class="close" aria-label="Close">\xD7</button><div id="panel"></div></dialog><script>const SIGNED_IN=/*SESSION_STATE*/false;const COURSE_TITLES=[["Find one sensation","\u090F\u0915 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u091A\u0941\u0928\u0947\u0902"],["Notice the checking habit","\u0916\u0941\u0926 \u0915\u094B \u092A\u0930\u0916\u0928\u093E \u092A\u0939\u091A\u093E\u0928\u0947\u0902"],["Breathe comfortably","\u0938\u0939\u091C \u0938\u093E\u0901\u0938 \u0932\u0947\u0902"],["Catch a prediction","\u0906\u0936\u0902\u0915\u093E \u092A\u0939\u091A\u093E\u0928\u0947\u0902"],["Recognise a body cue","\u0936\u0930\u0940\u0930 \u0915\u093E \u0938\u0902\u0915\u0947\u0924"],["Find words for a pause","\u0935\u093F\u0930\u093E\u092E \u0915\u0947 \u0932\u093F\u090F \u0936\u092C\u094D\u0926"],["Choose your anchor","\u0905\u092A\u0928\u093E \u0938\u0902\u0915\u0947\u0924 \u091A\u0941\u0928\u0947\u0902"],["Check the evidence","\u0905\u0928\u0941\u092E\u093E\u0928 \u091C\u093E\u0901\u091A\u0947\u0902"],["Write a believable reply","\u092D\u0930\u094B\u0938\u0947\u092E\u0902\u0926 \u091C\u0935\u093E\u092C"],["Return after a distraction","\u0927\u094D\u092F\u093E\u0928 \u092B\u093F\u0930 \u0932\u094C\u091F\u093E\u090F\u0901"],["Plan for a tense moment","\u0926\u092C\u093E\u0935 \u0915\u0947 \u092A\u0932 \u0915\u0940 \u0924\u0948\u092F\u093E\u0930\u0940"],["Name a preference","\u0905\u092A\u0928\u0940 \u092A\u0938\u0902\u0926 \u092A\u0939\u091A\u093E\u0928\u0947\u0902"],["Practise before closeness","\u0915\u0930\u0940\u092C \u0906\u0928\u0947 \u0938\u0947 \u092A\u0939\u0932\u0947"],["Keep one useful response","\u090F\u0915 \u0924\u0930\u0940\u0915\u093E \u091A\u0941\u0928\u0947\u0902"],["Ask about comfort","\u0938\u0939\u091C\u0924\u093E \u092A\u0930 \u092C\u093E\u0924 \u0915\u0930\u0947\u0902"],["Try pressure-free touch","\u092C\u093F\u0928\u093E \u0926\u092C\u093E\u0935 \u0915\u093E \u0938\u094D\u092A\u0930\u094D\u0936"],["Give a small piece of feedback","\u091B\u094B\u091F\u093E \u092C\u0926\u0932\u093E\u0935 \u092E\u093E\u0901\u0917\u0947\u0902"],["Listen and check","\u0938\u0941\u0928\u0915\u0930 \u092A\u0941\u0937\u094D\u091F\u093F \u0915\u0930\u0947\u0902"],["Choose closeness together","\u0938\u093E\u0925 \u0915\u093E \u0924\u0930\u0940\u0915\u093E \u091A\u0941\u0928\u0947\u0902"],["Rehearse a difficult moment","\u0915\u0920\u093F\u0928 \u092A\u0932 \u0915\u093E \u0905\u092D\u094D\u092F\u093E\u0938"],["Choose what comes next","\u0906\u0917\u0947 \u0915\u0940 \u0930\u093E\u0939"]];
let hi=new URLSearchParams(location.search).get('lang')==='hi';
const t=(en,hn)=>hi?hn:en;
const by=id=>document.getElementById(id);
const member=()=>'/member?lang='+(hi?'hi':'en');
const titles=COURSE_TITLES;
const practices=[
 ['Come back to the moment','\u0907\u0938 \u092A\u0932 \u092E\u0947\u0902 \u0932\u094C\u091F\u0947\u0902','Try a sensory exercise when your mind starts checking how you\u2019re doing.','\u0916\u0941\u0926 \u0915\u094B \u092A\u0930\u0916\u0928\u0947 \u0932\u0917\u0947\u0902 \u0924\u094B \u090F\u0915 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u092A\u0930 \u0927\u094D\u092F\u093E\u0928 \u0932\u094C\u091F\u093E\u090F\u0901\u0964'],
 ['Breathe before intimacy','\u0938\u0939\u091C \u0938\u093E\u0901\u0938 \u0932\u0947\u0902','Follow a gentle rhythm, with optional spoken cues.','\u0927\u0940\u092E\u0940 \u0932\u092F \u0905\u092A\u0928\u093E\u090F\u0901\u0964 \u091A\u093E\u0939\u0947\u0902 \u0924\u094B \u0906\u0935\u093E\u091C\u093C \u092E\u0947\u0902 \u0928\u093F\u0930\u094D\u0926\u0947\u0936 \u0938\u0941\u0928\u0947\u0902\u0964'],
 ['Ask for a pause','\u0935\u093F\u0930\u093E\u092E \u092E\u093E\u0901\u0917\u0947\u0902','Find a sentence that feels natural when you want to slow down.','\u0927\u0940\u092E\u0947 \u091A\u0932\u0928\u0947 \u0915\u0940 \u0905\u092A\u0928\u0940 \u092C\u093E\u0924 \u0938\u0939\u091C \u0936\u092C\u094D\u0926\u094B\u0902 \u092E\u0947\u0902 \u0915\u0939\u0947\u0902\u0964']
];
const groups=()=>[t('Notice pressure','\u0926\u092C\u093E\u0935 \u092A\u0939\u091A\u093E\u0928\u0947\u0902'),t('Respond to worry','\u091A\u093F\u0902\u0924\u093E \u0915\u093E \u091C\u0935\u093E\u092C \u0926\u0947\u0902'),t('Connect at your pace','\u0905\u092A\u0928\u0940 \u0917\u0924\u093F \u0938\u0947 \u091C\u0941\u0921\u093C\u0947\u0902')];
const questions=[
 ['I start anticipating what could go wrong.','\u092E\u0948\u0902 \u092A\u0939\u0932\u0947 \u0938\u0947 \u0938\u094B\u091A\u0928\u0947 \u0932\u0917\u0924\u093E \u0939\u0942\u0901 \u0915\u093F \u0915\u094D\u092F\u093E \u0917\u0932\u0924 \u0939\u094B \u0938\u0915\u0924\u093E \u0939\u0948\u0964',1],
 ['I catch myself checking how I am doing.','\u092E\u0948\u0902 \u0916\u0941\u0926 \u0915\u094B \u092A\u0930\u0916\u0928\u0947 \u0932\u0917\u0924\u093E \u0939\u0942\u0901\u0964',0],
 ['It feels hard to say I want a pause.','\u0935\u093F\u0930\u093E\u092E \u092E\u093E\u0901\u0917\u0928\u093E \u092E\u0941\u0936\u094D\u0915\u093F\u0932 \u0932\u0917\u0924\u093E \u0939\u0948\u0964',2],
 ['My shoulders or jaw feel tense.','\u092E\u0947\u0930\u0947 \u0915\u0902\u0927\u094B\u0902 \u092F\u093E \u091C\u092C\u0921\u093C\u0947 \u092E\u0947\u0902 \u0924\u0928\u093E\u0935 \u0932\u0917\u0924\u093E \u0939\u0948\u0964',1],
 ['My attention drifts away from what I feel.','\u092E\u0947\u0930\u093E \u0927\u094D\u092F\u093E\u0928 \u0905\u092A\u0928\u0940 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u0938\u0947 \u0939\u091F \u091C\u093E\u0924\u093E \u0939\u0948\u0964',0],
 ['I guess what my partner thinks about me.','\u092E\u0948\u0902 \u0905\u0928\u0941\u092E\u093E\u0928 \u0932\u0917\u093E\u0924\u093E \u0939\u0942\u0901 \u0915\u093F \u0938\u093E\u0925\u0940 \u092E\u0947\u0930\u0947 \u092C\u093E\u0930\u0947 \u092E\u0947\u0902 \u0915\u094D\u092F\u093E \u0938\u094B\u091A\u0924\u0947 \u0939\u0948\u0902\u0964',2],
 ['I feel rushed before closeness.','\u0915\u0930\u0940\u092C \u0906\u0928\u0947 \u0938\u0947 \u092A\u0939\u0932\u0947 \u092E\u0941\u091D\u0947 \u091C\u0932\u094D\u0926\u092C\u093E\u091C\u093C\u0940 \u092E\u0939\u0938\u0942\u0938 \u0939\u094B\u0924\u0940 \u0939\u0948\u0964',1],
 ['I keep comparing this moment with a past one.','\u092E\u0948\u0902 \u0907\u0938 \u092A\u0932 \u0915\u0940 \u0924\u0941\u0932\u0928\u093E \u092C\u0940\u0924\u0947 \u0905\u0928\u0941\u092D\u0935 \u0938\u0947 \u0915\u0930\u0924\u093E \u0930\u0939\u0924\u093E \u0939\u0942\u0901\u0964',0],
 ['I struggle to describe what feels comfortable.','\u0915\u094D\u092F\u093E \u0938\u0939\u091C \u0932\u0917\u0924\u093E \u0939\u0948 \u092F\u0939 \u092C\u0924\u093E\u0928\u093E \u092E\u0941\u0936\u094D\u0915\u093F\u0932 \u0939\u0948\u0964',2],
 ['It takes time to settle after a worrying thought.','\u091A\u093F\u0902\u0924\u093E \u0935\u093E\u0932\u093E \u0935\u093F\u091A\u093E\u0930 \u0906\u0928\u0947 \u0915\u0947 \u092C\u093E\u0926 \u0938\u0939\u091C \u0939\u094B\u0928\u0947 \u092E\u0947\u0902 \u0938\u092E\u092F \u0932\u0917\u0924\u093E \u0939\u0948\u0964',1]
];
function render(){
 document.documentElement.lang=hi?'hi':'en';
 by('nav').innerHTML='<a href="/" class="brand"><i class="mark"></i>Quietly</a><nav><a href="#practices">'+t('Free exercises','\u092E\u0941\u092B\u093C\u094D\u0924 \u0905\u092D\u094D\u092F\u093E\u0938')+'</a><a href="#course">'+t('The course','\u0915\u094B\u0930\u094D\u0938')+'</a></nav><button class="language" id="lang">'+t('\u0939\u093F\u0928\u094D\u0926\u0940','English')+'</button><a class="cta outline" href="'+(SIGNED_IN?member():'/sign-in?lang='+(hi?'hi':'en'))+'">'+(SIGNED_IN?t('My programme','\u092E\u0947\u0930\u093E \u0915\u093E\u0930\u094D\u092F\u0915\u094D\u0930\u092E'):t('Sign in','\u0938\u093E\u0907\u0928 \u0907\u0928'))+'</a>';
 by('lang').onclick=()=>{hi=!hi;history.replaceState(null,'','?lang='+(hi?'hi':'en')+location.hash);render()};
 const faqs=[[t('What does \u20B9299 include?','\u20B9299 \u092E\u0947\u0902 \u0915\u094D\u092F\u093E \u092E\u093F\u0932\u0924\u093E \u0939\u0948?'),t('All 21 guided exercises in English and Hindi, including solo alternatives to partner activities. Return to any lesson and keep your progress with the same account.','\u0905\u0902\u0917\u094D\u0930\u0947\u091C\u093C\u0940 \u0914\u0930 \u0939\u093F\u0928\u094D\u0926\u0940 \u0915\u0947 \u0938\u092D\u0940 21 \u0905\u092D\u094D\u092F\u093E\u0938, \u0938\u093E\u0925\u0940 \u0935\u093E\u0932\u0947 \u0905\u092D\u094D\u092F\u093E\u0938\u094B\u0902 \u0915\u0947 \u090F\u0915\u0932 \u0935\u093F\u0915\u0932\u094D\u092A \u0914\u0930 \u0909\u0938\u0940 \u0916\u093E\u0924\u0947 \u092E\u0947\u0902 \u0938\u0939\u0947\u091C\u0940 \u092A\u094D\u0930\u0917\u0924\u093F\u0964')],[t('Do I need a partner?','\u0915\u094D\u092F\u093E \u0938\u093E\u0925\u0940 \u091C\u093C\u0930\u0942\u0930\u0940 \u0939\u0948\u0902?'),t('You can complete every week on your own. For activities together, both adults choose whether to take part and can stop at any time.','\u0939\u0930 \u0938\u092A\u094D\u0924\u093E\u0939 \u0905\u0915\u0947\u0932\u0947 \u092A\u0942\u0930\u093E \u0915\u0930 \u0938\u0915\u0924\u0947 \u0939\u0948\u0902\u0964 \u0938\u093E\u0925 \u0915\u0930\u0928\u0947 \u092A\u0930 \u0926\u094B\u0928\u094B\u0902 \u0915\u0940 \u0938\u0939\u092E\u0924\u093F \u091C\u093C\u0930\u0942\u0930\u0940 \u0939\u0948 \u0914\u0930 \u0915\u094B\u0908 \u092D\u0940 \u0915\u092D\u0940 \u092D\u0940 \u0930\u0941\u0915 \u0938\u0915\u0924\u093E \u0939\u0948\u0964')],[t('What gets saved?','\u0915\u094D\u092F\u093E \u0938\u0939\u0947\u091C\u093E \u091C\u093E\u0924\u093E \u0939\u0948?'),t('The check-in runs in this tab and its answers clear when you close it. The member area stores your purchase access and completed days against your sign-in.','\u091A\u0947\u0915-\u0907\u0928 \u0915\u0947 \u091C\u0935\u093E\u092C \u0907\u0938\u0940 \u091F\u0948\u092C \u092E\u0947\u0902 \u0930\u0939\u0924\u0947 \u0939\u0948\u0902 \u0914\u0930 \u0907\u0938\u0947 \u092C\u0902\u0926 \u0915\u0930\u0928\u0947 \u092A\u0930 \u092E\u093F\u091F \u091C\u093E\u0924\u0947 \u0939\u0948\u0902\u0964 \u0938\u0926\u0938\u094D\u092F \u0916\u093E\u0924\u0947 \u092E\u0947\u0902 \u0916\u0930\u0940\u0926 \u0915\u0940 \u0938\u094D\u0925\u093F\u0924\u093F \u0914\u0930 \u092A\u0942\u0930\u0947 \u0915\u093F\u090F \u0917\u090F \u0926\u093F\u0928 \u0938\u0939\u0947\u091C\u0947 \u091C\u093E\u0924\u0947 \u0939\u0948\u0902\u0964')],[t('When should I speak to a clinician?','\u091A\u093F\u0915\u093F\u0924\u094D\u0938\u0915 \u0938\u0947 \u0915\u092C \u092C\u093E\u0924 \u0915\u0930\u0942\u0901?'),t('If erection difficulties keep happening, or worries are distressing, speak with a qualified clinician. This course teaches wellbeing skills and does not diagnose or promise recovery.','\u0905\u0917\u0930 \u0907\u0930\u0947\u0915\u094D\u0936\u0928 \u0915\u0940 \u0938\u092E\u0938\u094D\u092F\u093E \u0932\u0917\u093E\u0924\u093E\u0930 \u0939\u094B \u092F\u093E \u091A\u093F\u0902\u0924\u093E \u092A\u0930\u0947\u0936\u093E\u0928 \u0915\u0930\u0947 \u0924\u094B \u092F\u094B\u0917\u094D\u092F \u091A\u093F\u0915\u093F\u0924\u094D\u0938\u0915 \u0938\u0947 \u092C\u093E\u0924 \u0915\u0930\u0947\u0902\u0964 \u092F\u0939 \u0915\u094B\u0930\u094D\u0938 \u0916\u0941\u0936\u0939\u093E\u0932\u0940 \u0915\u0947 \u0905\u092D\u094D\u092F\u093E\u0938 \u0938\u093F\u0916\u093E\u0924\u093E \u0939\u0948\u0964 \u092F\u0939 \u0928\u093F\u0926\u093E\u0928 \u092F\u093E \u0920\u0940\u0915 \u0939\u094B\u0928\u0947 \u0915\u0940 \u0917\u093E\u0930\u0902\u091F\u0940 \u0928\u0939\u0940\u0902 \u0926\u0947\u0924\u093E\u0964')]];\r
 by('main').innerHTML='<section class="hero"><div class="intro"><span class="eyebrow">'+t('Intimacy & wellbeing','\u0905\u0902\u0924\u0930\u0902\u0917\u0924\u093E \u0914\u0930 \u0916\u0941\u0936\u0939\u093E\u0932\u0940')+'</span><h1>'+t('Get out of<br><em>your head.</em>','\u091A\u093F\u0902\u0924\u093E \u0938\u0947 \u0939\u091F\u0947\u0902\u0964<br><em>\u092A\u0932 \u092E\u0947\u0902 \u0932\u094C\u091F\u0947\u0902\u0964</em>')+'</h1><p>'+t('Private, guided exercises for the moments when worrying about performance gets in the way of feeling close.','\u0909\u0928 \u092A\u0932\u094B\u0902 \u0915\u0947 \u0932\u093F\u090F \u0928\u093F\u091C\u0940 \u0928\u093F\u0930\u094D\u0926\u0947\u0936\u093F\u0924 \u0905\u092D\u094D\u092F\u093E\u0938, \u091C\u092C \u092A\u094D\u0930\u0926\u0930\u094D\u0936\u0928 \u0915\u0940 \u091A\u093F\u0902\u0924\u093E \u091C\u0941\u0921\u093C\u093E\u0935 \u092E\u0939\u0938\u0942\u0938 \u0915\u0930\u0928\u0947 \u092E\u0947\u0902 \u0906\u0921\u093C\u0947 \u0906\u0924\u0940 \u0939\u0948\u0964')+'</p><div class="actions"><button class="cta" onclick="checkIn()">'+t('Find my starting point','\u0905\u092A\u0928\u0940 \u0936\u0941\u0930\u0941\u0906\u0924 \u091A\u0941\u0928\u0947\u0902')+'</button><a class="cta outline" href="#course">'+t('Explore the course','\u0915\u094B\u0930\u094D\u0938 \u0926\u0947\u0916\u0947\u0902')+'</a></div></div><div class="landscape"><button class="feature" onclick="practice(0)"><span class="playIcon">\u25B7</span><span><small>'+t('FREE GUIDED PRACTICE','\u092E\u0941\u092B\u093C\u094D\u0924 \u0928\u093F\u0930\u094D\u0926\u0947\u0936\u093F\u0924 \u0905\u092D\u094D\u092F\u093E\u0938')+'</small><strong>'+t('Come back to the moment','\u0907\u0938 \u092A\u0932 \u092E\u0947\u0902 \u0932\u094C\u091F\u0947\u0902')+'</strong></span></button></div></section><section class="section" id="practices"><span class="eyebrow">'+t('The practice room','\u0905\u092D\u094D\u092F\u093E\u0938 \u0915\u0915\u094D\u0937')+'</span><h2>'+t('What would help right now?','\u0905\u092D\u0940 \u0915\u094D\u092F\u093E \u092E\u0926\u0926\u0917\u093E\u0930 \u0939\u094B\u0917\u093E?')+'</h2><div class="cards">'+practices.map((p,i)=>'<button class="card" onclick="practice('+i+')"><span aria-hidden="true" class="art '+['a','b','c'][i]+'"></span><span class="card-body"><span class="eyebrow">'+[t('Attention','\u0927\u094D\u092F\u093E\u0928'),t('Breathing','\u0938\u093E\u0901\u0938'),t('Communication','\u092C\u093E\u0924\u091A\u0940\u0924')][i]+'</span><span role="heading" aria-level="3" style="display:block;font:26px/1.18 Georgia;margin:7px 0">'+t(p[0],p[1])+'</span><span>'+t(p[2],p[3])+'</span></span></button>').join('')+'</div></section><section class="course section" id="course"><div><span class="eyebrow">'+t('The 21-day course','21 \u0926\u093F\u0928 \u0915\u093E \u0915\u094B\u0930\u094D\u0938')+'</span><h2>'+t('Intimacy, at ease.','\u0938\u0939\u091C \u0905\u0902\u0924\u0930\u0902\u0917\u0924\u093E\u0964')+'</h2><p>'+t('Start with attention, practise responding to worry, then explore closeness alone or with a partner. Open each week to see its exercises.','\u092A\u0939\u0932\u0947 \u0927\u094D\u092F\u093E\u0928 \u0932\u094C\u091F\u093E\u090F\u0901, \u092B\u093F\u0930 \u091A\u093F\u0902\u0924\u093E \u092A\u0930 \u092A\u094D\u0930\u0924\u093F\u0915\u094D\u0930\u093F\u092F\u093E \u0915\u093E \u0905\u092D\u094D\u092F\u093E\u0938 \u0915\u0930\u0947\u0902\u0964 \u0905\u0902\u0924 \u092E\u0947\u0902 \u0905\u0915\u0947\u0932\u0947 \u092F\u093E \u0938\u093E\u0925\u0940 \u0915\u0947 \u0938\u093E\u0925 \u091C\u0941\u0921\u093C\u093E\u0935 \u0924\u0932\u093E\u0936\u0947\u0902\u0964 \u0905\u092D\u094D\u092F\u093E\u0938 \u0926\u0947\u0916\u0928\u0947 \u0915\u0947 \u0932\u093F\u090F \u0938\u092A\u094D\u0924\u093E\u0939 \u0916\u094B\u0932\u0947\u0902\u0964')+'</p><a class="cta" href="'+member()+'">'+t('Get the course \xB7 \u20B9299','\u0915\u094B\u0930\u094D\u0938 \u0932\u0947\u0902 \xB7 \u20B9299')+'</a><p><small>'+t('One payment \xB7 English and Hindi','\u090F\u0915 \u092C\u093E\u0930 \u092D\u0941\u0917\u0924\u093E\u0928 \xB7 \u0905\u0902\u0917\u094D\u0930\u0947\u091C\u093C\u0940 \u0914\u0930 \u0939\u093F\u0928\u094D\u0926\u0940')+'</small></p></div><div>'+groups().map((g,k)=>'<details '+(k===0?'open':'')+'><summary>'+t('Week ','\u0938\u092A\u094D\u0924\u093E\u0939 ')+(k+1)+' \xB7 '+g+'</summary><ol start="'+(k*7+1)+'">'+titles.slice(k*7,k*7+7).map(a=>'<li>'+t(...a)+'</li>').join('')+'</ol></details>').join('')+'</div></section><section class="section faq"><h2>'+t('Before you begin','\u0936\u0941\u0930\u0942 \u0915\u0930\u0928\u0947 \u0938\u0947 \u092A\u0939\u0932\u0947')+'</h2>'+faqs.map(([q,a])=>'<details><summary>'+q+'</summary><p>'+a+'</p></details>').join('')+'</section>';
 by('foot').textContent=t('Quietly by Vixoria Technologies \xB7 For adults 18+','\u0935\u093F\u0915\u094D\u0938\u094B\u0930\u093F\u092F\u093E \u091F\u0947\u0915\u094D\u0928\u094B\u0932\u0949\u091C\u0940\u091C\u093C \u0915\u093E Quietly \xB7 \u0915\u0947\u0935\u0932 18+ \u0935\u092F\u0938\u094D\u0915\u094B\u0902 \u0915\u0947 \u0932\u093F\u090F');
}
const modal=by('modal'),panel=by('panel');let timer=null,answers=[];
function stop(){clearInterval(timer);timer=null;window.speechSynthesis?.cancel()}
function closeSession(){stop();answers=[];panel.replaceChildren()}
by('close').onclick=()=>modal.close();modal.addEventListener('close',closeSession);
function display(label,title,body){stop();panel.innerHTML='<span class="eyebrow">'+label+'</span><h2 id="dialogTitle" tabindex="-1">'+title+'</h2>'+body;if(!modal.open)modal.showModal();by('dialogTitle').focus()}
function checkIn(index=0){if(index===0)answers=[];if(index===questions.length){
 const scores=[0,0,0],counts=[0,0,0];questions.forEach((q,i)=>{scores[q[2]]+=answers[i];counts[q[2]]++});const means=scores.map((s,i)=>s/counts[i]);const pick=means.indexOf(Math.max(...means));
 display(t('Private check-in','\u0928\u093F\u091C\u0940 \u091A\u0947\u0915-\u0907\u0928'),t('Your starting practice','\u0906\u092A\u0915\u0940 \u0936\u0941\u0930\u0941\u0906\u0924'),'<p>'+[t('Try shifting attention from checking to one physical sensation.','\u0916\u0941\u0926 \u0915\u094B \u092A\u0930\u0916\u0928\u0947 \u0938\u0947 \u0927\u094D\u092F\u093E\u0928 \u090F\u0915 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u0915\u0940 \u0913\u0930 \u0932\u093E\u0928\u093E \u0906\u091C\u093C\u092E\u093E\u090F\u0901\u0964'),t('Start with a comfortable breathing rhythm when you feel rushed or tense.','\u091C\u0932\u094D\u0926\u092C\u093E\u091C\u093C\u0940 \u092F\u093E \u0924\u0928\u093E\u0935 \u092E\u0947\u0902 \u0938\u093E\u0901\u0938 \u0915\u0940 \u0938\u0939\u091C \u0932\u092F \u0938\u0947 \u0936\u0941\u0930\u0942 \u0915\u0930\u0947\u0902\u0964'),t('Practise a phrase that makes asking for a pause easier.','\u0935\u093F\u0930\u093E\u092E \u092E\u093E\u0901\u0917\u0928\u0947 \u0915\u0947 \u0932\u093F\u090F \u0938\u0939\u091C \u0935\u093E\u0915\u094D\u092F \u0906\u091C\u093C\u092E\u093E\u090F\u0901\u0964')][pick]+'</p><button class="action" onclick="practice('+pick+')">'+t(...practices[pick].slice(0,2))+'</button><p class="weak">'+t('A practice suggestion based on your answers. No diagnostic score is calculated.','\u0906\u092A\u0915\u0947 \u091C\u0935\u093E\u092C\u094B\u0902 \u0938\u0947 \u091A\u0941\u0928\u093E \u0905\u092D\u094D\u092F\u093E\u0938\u0964 \u0915\u094B\u0908 \u0928\u0948\u0926\u093E\u0928\u093F\u0915 \u0938\u094D\u0915\u094B\u0930 \u0928\u0939\u0940\u0902 \u0928\u093F\u0915\u093E\u0932\u093E \u0917\u092F\u093E \u0939\u0948\u0964')+'</p>');answers=[];return}
 const q=questions[index];display(t('Private check-in','\u0928\u093F\u091C\u0940 \u091A\u0947\u0915-\u0907\u0928')+' \xB7 '+(index+1)+' / 10',t(q[0],q[1]),'<progress value="'+(index+1)+'" max="10"></progress><p>'+t('Thinking about recent experiences, how often does this fit?','\u0939\u093E\u0932 \u0915\u0947 \u0905\u0928\u0941\u092D\u0935\u094B\u0902 \u092E\u0947\u0902 \u0910\u0938\u093E \u0915\u093F\u0924\u0928\u0940 \u092C\u093E\u0930 \u0932\u0917\u093E?')+'</p><div class="choices">'+[t('Rarely','\u0915\u092D\u0940-\u0915\u092D\u093E\u0930'),t('Sometimes','\u0915\u092D\u0940-\u0915\u092D\u0940'),t('Often','\u0905\u0915\u094D\u0938\u0930'),t('Prefer to skip','\u091B\u094B\u0921\u093C\u0928\u093E \u091A\u093E\u0939\u0942\u0901\u0917\u093E')].map((v,j)=>'<button onclick="answer('+index+','+j+')">'+v+'</button>').join('')+'</div>')}
function answer(i,j){answers[i]=j===3?0:j;checkIn(i+1)}
const flows=[
 [['Pick up a cup at a comfortable temperature. Notice its weight and the surface against your palm.','\u0938\u0939\u091C \u0924\u093E\u092A\u092E\u093E\u0928 \u0935\u093E\u0932\u093E \u0915\u092A \u092A\u0915\u0921\u093C\u0947\u0902\u0964 \u0909\u0938\u0915\u093E \u0935\u091C\u093C\u0928 \u0914\u0930 \u0939\u0925\u0947\u0932\u0940 \u092A\u0930 \u0909\u0938\u0915\u0940 \u0938\u0924\u0939 \u092E\u0939\u0938\u0942\u0938 \u0915\u0930\u0947\u0902\u0964'],['Choose one detail. If you start thinking about how well you are doing, gently return to that detail.','\u090F\u0915 \u092C\u093E\u0924 \u091A\u0941\u0928\u0947\u0902\u0964 \u0916\u0941\u0926 \u0915\u094B \u092A\u0930\u0916\u0928\u0947 \u0932\u0917\u0947\u0902 \u0924\u094B \u0927\u0940\u0930\u0947 \u0938\u0947 \u0909\u0938\u0940 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u092A\u0930 \u0932\u094C\u091F\u0947\u0902\u0964'],['What made it easier to return? Answer silently. You can try the same shift during a moment of closeness.','\u0932\u094C\u091F\u0928\u093E \u0915\u093F\u0938\u0938\u0947 \u0906\u0938\u093E\u0928 \u0939\u0941\u0906? \u092E\u0928 \u092E\u0947\u0902 \u091C\u0935\u093E\u092C \u0926\u0947\u0902\u0964 \u0915\u0930\u0940\u092C \u0939\u094B\u0928\u0947 \u092A\u0930 \u092D\u0940 \u092F\u0939\u0940 \u0924\u0930\u0940\u0915\u093E \u0906\u091C\u093C\u092E\u093E \u0938\u0915\u0924\u0947 \u0939\u0948\u0902\u0964']],[],
 [['Imagine you want a little more time. Notice one sign that tells you this, such as tight shoulders.','\u0938\u094B\u091A\u0947\u0902 \u0915\u093F \u0906\u092A\u0915\u094B \u0925\u094B\u0921\u093C\u093E \u0938\u092E\u092F \u091A\u093E\u0939\u093F\u090F\u0964 \u090F\u0915 \u0938\u0902\u0915\u0947\u0924 \u092A\u0939\u091A\u093E\u0928\u0947\u0902, \u091C\u0948\u0938\u0947 \u0915\u0902\u0927\u094B\u0902 \u092E\u0947\u0902 \u0916\u093F\u0902\u091A\u093E\u0935\u0964'],['Say this privately: \u201CI like being close to you. Can we slow down?\u201D Try it again in your own words.','\u0905\u0915\u0947\u0932\u0947 \u0915\u0939\u0947\u0902 \u201C\u092E\u0941\u091D\u0947 \u0924\u0941\u092E\u094D\u0939\u093E\u0930\u0947 \u0915\u0930\u0940\u092C \u0930\u0939\u0928\u093E \u0905\u091A\u094D\u091B\u093E \u0932\u0917\u0924\u093E \u0939\u0948\u0964 \u0915\u094D\u092F\u093E \u0939\u092E \u0925\u094B\u0921\u093C\u093E \u0927\u0940\u092E\u0947 \u091A\u0932\u0947\u0902?\u201D \u092B\u093F\u0930 \u0905\u092A\u0928\u0947 \u0936\u092C\u094D\u0926\u094B\u0902 \u092E\u0947\u0902 \u0915\u0939\u0947\u0902\u0964'],['Choose what you would like to ask for next: a conversation, holding hands, or stopping. Say the whole request once.','\u0906\u0917\u0947 \u0915\u094D\u092F\u093E \u091A\u093E\u0939\u0947\u0902\u0917\u0947 \u091A\u0941\u0928\u0947\u0902: \u092C\u093E\u0924\u091A\u0940\u0924, \u0939\u093E\u0925 \u092A\u0915\u0921\u093C\u0928\u093E \u092F\u093E \u0930\u0941\u0915\u0928\u093E\u0964 \u092A\u0942\u0930\u093E \u0905\u0928\u0941\u0930\u094B\u0927 \u090F\u0915 \u092C\u093E\u0930 \u0915\u0939\u0947\u0902\u0964']]];
function practice(i,step=0){if(i===1)return breathing();const steps=flows[i];if(step===steps.length){display(t('Practice complete','\u0905\u092D\u094D\u092F\u093E\u0938 \u092A\u0942\u0930\u093E \u0939\u0941\u0906'),t('Take a moment.','\u090F\u0915 \u092A\u0932 \u0920\u0939\u0930\u0947\u0902\u0964'),'<p>'+t('Keep one detail or phrase you want to use again.','\u090F\u0915 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u092F\u093E \u0935\u093E\u0915\u094D\u092F \u091A\u0941\u0928\u0947\u0902 \u091C\u093F\u0938\u0947 \u092B\u093F\u0930 \u0905\u092A\u0928\u093E\u0928\u093E \u091A\u093E\u0939\u0947\u0902\u0917\u0947\u0964')+'</p><div class="actions"><button class="action" onclick="modal.close()">'+t('Finish','\u0938\u092E\u093E\u092A\u094D\u0924 \u0915\u0930\u0947\u0902')+'</button><a href="#course" onclick="modal.close()">'+t('See the 21 days','21 \u0926\u093F\u0928 \u0926\u0947\u0916\u0947\u0902')+'</a></div>');return}
 display(t('Free practice','\u092E\u0941\u092B\u093C\u094D\u0924 \u0905\u092D\u094D\u092F\u093E\u0938')+' \xB7 '+(step+1)+' / '+steps.length,t(...practices[i].slice(0,2)),'<progress value="'+(step+1)+'" max="3"></progress><p class="step">'+t(...steps[step])+'</p><div class="actions">'+(step?'<button onclick="practice('+i+','+(step-1)+')">'+t('Back','\u092A\u0940\u091B\u0947')+'</button>':'')+'<button class="action" onclick="practice('+i+','+(step+1)+')">'+(step===2?t('Complete practice','\u0905\u092D\u094D\u092F\u093E\u0938 \u092A\u0942\u0930\u093E \u0915\u0930\u0947\u0902'):t('Continue','\u0906\u0917\u0947 \u092C\u0922\u093C\u0947\u0902'))+'</button></div>')}
function breathing(){display(t('Guided breathing','\u0928\u093F\u0930\u094D\u0926\u0947\u0936\u093F\u0924 \u0938\u093E\u0901\u0938'),t('Breathe at your pace','\u0905\u092A\u0928\u0940 \u0932\u092F \u092E\u0947\u0902 \u0938\u093E\u0901\u0938 \u0932\u0947\u0902'),'<p>'+t('Choose a length. Follow the circle only as comfortably as you like. Return to normal breathing whenever you wish.','\u0905\u0935\u0927\u093F \u091A\u0941\u0928\u0947\u0902\u0964 \u0905\u092A\u0928\u0940 \u0938\u0941\u0935\u093F\u0927\u093E \u0938\u0947 \u0917\u094B\u0932\u0947 \u0915\u0940 \u0932\u092F \u0905\u092A\u0928\u093E\u090F\u0901\u0964 \u091C\u092C \u091A\u093E\u0939\u0947\u0902 \u0938\u093E\u092E\u093E\u0928\u094D\u092F \u0938\u093E\u0901\u0938 \u0932\u0947\u0902\u0964')+'</p><label>'+t('Duration ','\u0905\u0935\u0927\u093F ')+'<select id="length"><option value="60">1 min</option><option value="180">3 min</option><option value="300">5 min</option></select></label><div class="orb" id="orb"></div><strong id="cue" aria-live="polite"></strong><p id="clock">1:00</p><label><input type="checkbox" id="voice"> '+t('Spoken cues','\u0906\u0935\u093E\u091C\u093C \u092E\u0947\u0902 \u0928\u093F\u0930\u094D\u0926\u0947\u0936')+'</label><div class="actions"><button id="run" class="action">'+t('Start','\u0936\u0941\u0930\u0942 \u0915\u0930\u0947\u0902')+'</button><button id="reset">'+t('Reset','\u092B\u093F\u0930 \u0938\u0947')+'</button></div>');
 const length=by('length'),orb=by('orb'),voice=by('voice'),run=by('run');voice.disabled=!window.speechSynthesis;let elapsed=0,previous=-1;function draw(){let left=Number(length.value)-elapsed;by('clock').textContent=Math.floor(left/60)+':'+String(left%60).padStart(2,'0');if(!left){stop();orb.classList.remove('pulse');by('cue').textContent=t('Session complete','\u0938\u0924\u094D\u0930 \u092A\u0942\u0930\u093E \u0939\u0941\u0906');run.disabled=true;return}const phase=elapsed%10<4?0:1;if(phase!==previous){previous=phase;const cue=phase?t('Breathe out','\u0938\u093E\u0901\u0938 \u091B\u094B\u0921\u093C\u0947\u0902'):t('Breathe in','\u0938\u093E\u0901\u0938 \u0932\u0947\u0902');by('cue').textContent=cue;if(voice.checked){const u=new SpeechSynthesisUtterance(cue);u.lang=hi?'hi-IN':'en-IN';speechSynthesis.speak(u)}}}length.onchange=()=>by('clock').textContent=Number(length.value)/60+':00';by('reset').onclick=breathing;run.onclick=()=>{if(timer){stop();orb.style.animationPlayState='paused';run.textContent=t('Resume','\u091C\u093E\u0930\u0940 \u0930\u0916\u0947\u0902');return}length.disabled=true;orb.classList.add('pulse');orb.style.animationPlayState='running';run.textContent=t('Pause','\u0930\u094B\u0915\u0947\u0902');draw();timer=setInterval(()=>{elapsed++;draw()},1000)}}
render();<\/script></body></html>\r
`;
var STYLE = `*{box-sizing:border-box}html{scroll-behavior:smooth;scroll-padding-top:24px}body{margin:0;background:#fbfaf6;color:#253c36;font:16px/1.55 "Segoe UI",Arial,sans-serif}button,input,select{font:inherit}a{color:inherit}button,a.cta{cursor:pointer}button{color:inherit}.wrap,header,.member{width:min(1184px,90%);margin:auto}header{height:80px;display:flex;align-items:center;gap:28px}header a{text-decoration:none}header nav{display:flex;align-items:center;gap:28px}button,.cta{background:none;border:0}.brand{display:inline-flex;align-items:center;gap:9px;margin-right:auto;font:600 33px/1 Georgia;letter-spacing:-2px}.mark{display:inline-block;width:27px;height:27px;background:repeating-radial-gradient(ellipse at 0 100%,transparent 0 3px,#ab6047 4px 6px,transparent 7px 9px);border-radius:2px 100% 2px 4px}.language{border-left:1px solid #d8d9d1;padding-left:18px}.cta,.primary,dialog button.action{border-radius:8px;background:#204b40;color:white;display:inline-flex;align-items:center;justify-content:center;padding:12px 19px;text-decoration:none;font-weight:600}.outline{background:transparent;color:#22483b;border:1px solid #9eafa4}.hero{display:grid;grid-template-columns:1fr 1fr;overflow:hidden;border-radius:24px;background:#e9eee4;min-height:452px}.intro{padding:clamp(28px,4.1vw,65px);align-self:center}.eyebrow{display:block;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.14em;color:#566b5c}.hero h1,h2,h3,.member h1{font-family:Georgia,"Noto Serif Devanagari",serif;font-weight:normal}.hero h1{font-size:clamp(50px,5.3vw,84px);line-height:1.015;letter-spacing:-.055em;margin:19px 0}.hero em{font-weight:normal;color:#6e7053}.intro p{max-width:38ch;margin:0 0 24px}.actions{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.landscape{background:linear-gradient(0deg,#172c28c9,transparent 53%),url('/mountains.jpg') center/cover;display:flex;align-items:end;padding:27px}.feature{display:flex;align-items:center;text-align:left;gap:14px;width:100%;padding:17px;color:white;background:#24342e91;border:1px solid #ffffff61;border-radius:14px;backdrop-filter:blur(6px)}.feature small,.feature strong{display:block}.playIcon{width:43px;height:43px;display:grid;place-items:center;background:#f7efdc;color:#244538;border-radius:50%;flex-shrink:0}.section{padding:54px 0 0}.section h2,.member h1{font-size:clamp(34px,3.5vw,52px);letter-spacing:-.045em;line-height:1.08;margin:9px 0 20px}.sectionHead{display:flex;align-items:end;justify-content:space-between;gap:16px}.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:17px}.card{display:flex;flex-direction:column;align-items:stretch;text-align:left;padding:0;border:1px solid #d9dcd1;border-radius:15px;overflow:hidden;background:white;transition:transform .18s}.card:hover{transform:translateY(-3px)}.art{height:96px;position:relative;overflow:hidden;background:var(--paper)}.art:after{content:'';position:absolute;inset:-65% -7% -65% 22%;border-radius:50%;background:repeating-radial-gradient(ellipse at 45% 50%,transparent 0 10px,var(--ink) 11px 12px,transparent 13px 18px);transform:rotate(var(--turn))}.art.a{--paper:#e9bb94;--ink:#a96744;--turn:-20deg}.art.b{--paper:#cbdad3;--ink:#689184;--turn:24deg}.art.c{--paper:#e2d9eb;--ink:#9984a4;--turn:-40deg}.card-body{padding:19px}.card h3{font-size:26px;letter-spacing:-.035em;line-height:1.12;margin:8px 0}.card p{margin:0;font-size:15px;color:#52625a}.course{display:grid;grid-template-columns:1fr 1.1fr;gap:7%;background:#203e34;color:#f6f2e6;margin-top:54px;padding:clamp(25px,4vw,58px);border-radius:20px}.course .eyebrow{color:#d2c69f}.course .cta{background:#f3d8ab;color:#25382e}.course details{border-top:1px solid #718278;padding:13px 0}.course summary,details summary{cursor:pointer;font-weight:600}.course li{font-size:15px;margin:3px 0}.faq{max-width:820px}.faq details{border-bottom:1px solid #cbd1c6;padding:14px 0}.foot{margin-top:48px;border-top:1px solid #cbd1c6;padding:24px 0;color:#526258;font-size:14px}.foot p{max-width:78ch}.member{max-width:820px;margin:35px auto 70px}.member article,dialog{background:#fcfbf6;border:1px solid #cbd2c5;border-radius:18px;padding:clamp(20px,4vw,36px)}dialog{width:min(94vw,530px);max-height:90dvh;color:inherit;box-shadow:0 25px 110px #15291f40}dialog::backdrop{background:#192e28b8}dialog h2,.member h2{font-size:33px;letter-spacing:-.035em;line-height:1.12;margin:14px 0}.close{float:right;border:1px solid #c5cec3;border-radius:50%;width:36px;height:36px;font-size:22px}.choices{display:grid;gap:8px;margin:17px 0}.choices button,.row{border:1px solid #cbd4c9;background:#fff;border-radius:9px;padding:11px 15px;text-align:left}.row{display:flex;justify-content:space-between;align-items:center;margin:7px 0;text-decoration:none;gap:14px}.choices button:hover,.row:hover{background:#eaf0e6}.orb{width:95px;height:95px;border-radius:50%;background:radial-gradient(circle at 33% 22%,#eddeac,#7a9a80);margin:33px auto;box-shadow:0 0 0 12px #e0e9dc}.pulse{animation:pulse 10s infinite}@keyframes pulse{0%,100%{transform:scale(.8)}40%{transform:scale(1.15)}}progress{display:block;width:100%;accent-color:#537a5b;height:10px;margin:12px 0 18px}.weak{font-size:14px;color:#506155}.member form{margin:18px 0}.member button{border-radius:8px}.step{font-size:20px;min-height:75px}button:focus-visible,a:focus-visible,summary:focus-visible{outline:3px solid #b7673e;outline-offset:3px}[hidden]{display:none!important}@media(max-width:760px){header{height:66px;gap:12px}header nav{display:none}.brand{font-size:29px}.language{padding:3px 6px;border:0}header .cta{font-size:14px;padding:8px 10px}.hero,.course{grid-template-columns:1fr}.hero h1{font-size:52px}.intro{padding:29px 24px}.landscape{min-height:185px;padding:15px}.cards{grid-template-columns:1fr}.card{display:grid;grid-template-columns:85px 1fr}.art{height:100%;min-height:108px}.card-body{padding:15px}.section{padding-top:36px}.course{margin-top:34px;gap:24px}.sectionHead{display:block}.wrap,header,.member{width:92%}}@media(prefers-reduced-motion:reduce){*{scroll-behavior:auto!important;animation:none!important;transition:none!important}}`;
var PHOTO = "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";
var LESSONS = [["Find one sensation", "Hold a cup at a comfortable temperature. Notice its weight, surface and warmth.", "Choose one detail. When your attention drifts, return to that detail once.", "What helped you return?", "\u090F\u0915 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u091A\u0941\u0928\u0947\u0902", "\u0906\u0930\u093E\u092E\u0926\u093E\u092F\u0915 \u0924\u093E\u092A\u092E\u093E\u0928 \u0935\u093E\u0932\u093E \u0915\u092A \u092A\u0915\u0921\u093C\u0947\u0902\u0964 \u0909\u0938\u0915\u093E \u0935\u091C\u093C\u0928, \u0938\u0924\u0939 \u0914\u0930 \u0924\u093E\u092A\u092E\u093E\u0928 \u092E\u0939\u0938\u0942\u0938 \u0915\u0930\u0947\u0902\u0964", "\u090F\u0915 \u092C\u093E\u0924 \u091A\u0941\u0928\u0947\u0902\u0964 \u0927\u094D\u092F\u093E\u0928 \u092D\u091F\u0915\u0947 \u0924\u094B \u0909\u0938\u0940 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u092A\u0930 \u090F\u0915 \u092C\u093E\u0930 \u0932\u094C\u091F\u0947\u0902\u0964", "\u0932\u094C\u091F\u0928\u0947 \u092E\u0947\u0902 \u0915\u093F\u0938\u0938\u0947 \u092E\u0926\u0926 \u092E\u093F\u0932\u0940?"], ["Notice the checking habit", "Recall an ordinary moment when you wondered how you were doing. Name the question you asked yourself.", "Rest your hand on your sleeve. Shift attention from the question to the fabric. Practise the shift twice.", "What sign told you that you were checking?", "\u0916\u0941\u0926 \u0915\u094B \u092A\u0930\u0916\u0928\u093E \u092A\u0939\u091A\u093E\u0928\u0947\u0902", "\u0915\u094B\u0908 \u0938\u093E\u0927\u093E\u0930\u0923 \u092A\u0932 \u092F\u093E\u0926 \u0915\u0930\u0947\u0902 \u091C\u092C \u0906\u092A\u0928\u0947 \u0938\u094B\u091A\u093E \u0915\u093F \u0906\u092A \u0915\u0948\u0938\u093E \u0915\u0930 \u0930\u0939\u0947 \u0939\u0948\u0902\u0964 \u092E\u0928 \u092E\u0947\u0902 \u0906\u092F\u093E \u0938\u0935\u093E\u0932 \u092A\u0939\u091A\u093E\u0928\u0947\u0902\u0964", "\u0939\u093E\u0925 \u0906\u0938\u094D\u0924\u0940\u0928 \u092A\u0930 \u0930\u0916\u0947\u0902\u0964 \u0938\u0935\u093E\u0932 \u0938\u0947 \u0915\u092A\u0921\u093C\u0947 \u0915\u0940 \u092C\u0928\u093E\u0935\u091F \u092A\u0930 \u0927\u094D\u092F\u093E\u0928 \u0932\u093E\u090F\u0901\u0964 \u0926\u094B \u092C\u093E\u0930 \u0906\u091C\u093C\u092E\u093E\u090F\u0901\u0964", "\u0915\u093F\u0938 \u0938\u0902\u0915\u0947\u0924 \u0938\u0947 \u092A\u0924\u093E \u091A\u0932\u093E \u0915\u093F \u0906\u092A \u0916\u0941\u0926 \u0915\u094B \u092A\u0930\u0916 \u0930\u0939\u0947 \u0925\u0947?"], ["Breathe comfortably", "Sit with your back supported. Let your breath settle naturally.", "Follow a few gentle breaths. Count only if comfortable. If you feel dizzy, stop and breathe normally.", "Did counting or simply noticing feel easier?", "\u0938\u0939\u091C \u0938\u093E\u0901\u0938 \u0932\u0947\u0902", "\u092A\u0940\u0920 \u091F\u093F\u0915\u093E\u0915\u0930 \u092C\u0948\u0920\u0947\u0902\u0964 \u0938\u093E\u0901\u0938 \u0915\u094B \u0905\u092A\u0928\u0940 \u0932\u092F \u092E\u0947\u0902 \u0906\u0928\u0947 \u0926\u0947\u0902\u0964", "\u0915\u0941\u091B \u0938\u0939\u091C \u0938\u093E\u0901\u0938\u094B\u0902 \u092A\u0930 \u0927\u094D\u092F\u093E\u0928 \u0926\u0947\u0902\u0964 \u0917\u093F\u0928\u0928\u093E \u0905\u091A\u094D\u091B\u093E \u0932\u0917\u0947 \u0924\u092D\u0940 \u0917\u093F\u0928\u0947\u0902\u0964 \u091A\u0915\u094D\u0915\u0930 \u0906\u090F \u0924\u094B \u0930\u0941\u0915\u0915\u0930 \u0938\u093E\u092E\u093E\u0928\u094D\u092F \u0938\u093E\u0901\u0938 \u0932\u0947\u0902\u0964", "\u0917\u093F\u0928\u0928\u093E \u092F\u093E \u092C\u0938 \u0927\u094D\u092F\u093E\u0928 \u0926\u0947\u0928\u093E, \u0915\u094D\u092F\u093E \u0938\u0939\u091C \u0932\u0917\u093E?"], ["Catch a prediction", "Recall a moment you felt pressure. Finish the sentence \u201CI was afraid that\u2026\u201D in your head.", "Separate one thing you observed from one thing you predicted. Try saying each in your own words.", "Which part is still unknown?", "\u0906\u0936\u0902\u0915\u093E \u092A\u0939\u091A\u093E\u0928\u0947\u0902", "\u0926\u092C\u093E\u0935 \u0915\u093E \u090F\u0915 \u092A\u0932 \u092F\u093E\u0926 \u0915\u0930\u0947\u0902\u0964 \u092E\u0928 \u092E\u0947\u0902 \u0935\u093E\u0915\u094D\u092F \u092A\u0942\u0930\u093E \u0915\u0930\u0947\u0902 \u201C\u092E\u0941\u091D\u0947 \u0921\u0930 \u0925\u093E \u0915\u093F\u2026\u201D\u0964", "\u091C\u094B \u0926\u0947\u0916\u093E \u0914\u0930 \u091C\u093F\u0938\u0915\u093E \u0905\u0928\u0941\u092E\u093E\u0928 \u0932\u0917\u093E\u092F\u093E, \u0909\u0928\u094D\u0939\u0947\u0902 \u0905\u0932\u0917 \u0915\u0930\u0915\u0947 \u0905\u092A\u0928\u0947 \u0936\u092C\u094D\u0926\u094B\u0902 \u092E\u0947\u0902 \u0915\u0939\u0947\u0902\u0964", "\u0915\u094C\u0928 \u0938\u0940 \u092C\u093E\u0924 \u0905\u092D\u0940 \u092A\u0924\u093E \u0928\u0939\u0940\u0902 \u0939\u0948?"], ["Recognise a body cue", "Notice where you feel effort while sitting, perhaps your hands or shoulders.", "Let one area rest more comfortably. Notice whether your attention changes. You can leave the sensation as it is.", "Which cue might remind you to pause?", "\u0936\u0930\u0940\u0930 \u0915\u093E \u0938\u0902\u0915\u0947\u0924", "\u092C\u0948\u0920\u0947 \u0939\u0941\u090F \u0927\u094D\u092F\u093E\u0928 \u0926\u0947\u0902 \u0915\u093F \u0915\u0939\u093E\u0901 \u0916\u093F\u0902\u091A\u093E\u0935 \u0939\u0948, \u091C\u0948\u0938\u0947 \u0939\u093E\u0925\u094B\u0902 \u092F\u093E \u0915\u0902\u0927\u094B\u0902 \u092E\u0947\u0902\u0964", "\u090F\u0915 \u0939\u093F\u0938\u094D\u0938\u0947 \u0915\u094B \u0906\u0930\u093E\u092E \u0938\u0947 \u091F\u093F\u0915\u093E\u090F\u0901\u0964 \u0927\u094D\u092F\u093E\u0928 \u092E\u0947\u0902 \u092C\u0926\u0932\u093E\u0935 \u0926\u0947\u0916\u0947\u0902\u0964 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u091C\u0948\u0938\u0940 \u0939\u0948 \u0935\u0948\u0938\u0940 \u092D\u0940 \u0930\u0939\u0928\u0947 \u0926\u0947\u0902\u0964", "\u0915\u094C\u0928 \u0938\u093E \u0938\u0902\u0915\u0947\u0924 \u0935\u093F\u0930\u093E\u092E \u092F\u093E\u0926 \u0926\u093F\u0932\u093E \u0938\u0915\u0924\u093E \u0939\u0948?"], ["Find words for a pause", "Alone, say \u201CI like being close to you. Can we slow down?\u201D", "Try it again in the language you usually speak. Change any words that feel borrowed.", "Which words sound like you?", "\u0935\u093F\u0930\u093E\u092E \u0915\u0947 \u0932\u093F\u090F \u0936\u092C\u094D\u0926", "\u0905\u0915\u0947\u0932\u0947 \u0915\u0939\u0947\u0902 \u201C\u092E\u0941\u091D\u0947 \u0924\u0941\u092E\u094D\u0939\u093E\u0930\u0947 \u0915\u0930\u0940\u092C \u0930\u0939\u0928\u093E \u0905\u091A\u094D\u091B\u093E \u0932\u0917\u0924\u093E \u0939\u0948\u0964 \u0915\u094D\u092F\u093E \u0939\u092E \u0925\u094B\u0921\u093C\u093E \u0927\u0940\u092E\u0947 \u091A\u0932\u0947\u0902?\u201D", "\u0905\u092A\u0928\u0940 \u0930\u094B\u091C\u093C \u0915\u0940 \u092D\u093E\u0937\u093E \u092E\u0947\u0902 \u0926\u094B\u0939\u0930\u093E\u090F\u0901\u0964 \u091C\u094B \u0936\u092C\u094D\u0926 \u0905\u092A\u0928\u0947 \u0928 \u0932\u0917\u0947\u0902 \u0909\u0928\u094D\u0939\u0947\u0902 \u092C\u0926\u0932\u0947\u0902\u0964", "\u0915\u094C\u0928 \u0938\u0947 \u0936\u092C\u094D\u0926 \u0906\u092A\u0915\u0947 \u0905\u092A\u0928\u0947 \u0932\u0917\u0947?"], ["Choose your anchor", "Try noticing the floor beneath your feet, then the texture of your sleeve.", "Choose the easier sensation. Let your attention wander and practise returning to it once.", "Where could you practise this tomorrow?", "\u0905\u092A\u0928\u093E \u0938\u0902\u0915\u0947\u0924 \u091A\u0941\u0928\u0947\u0902", "\u092A\u0948\u0930\u094B\u0902 \u0915\u0947 \u0928\u0940\u091A\u0947 \u091C\u093C\u092E\u0940\u0928 \u0914\u0930 \u092B\u093F\u0930 \u0906\u0938\u094D\u0924\u0940\u0928 \u0915\u0940 \u092C\u0928\u093E\u0935\u091F \u092E\u0939\u0938\u0942\u0938 \u0915\u0930\u0947\u0902\u0964", "\u091C\u094B \u0906\u0938\u093E\u0928 \u0932\u0917\u0947 \u0909\u0938\u0947 \u091A\u0941\u0928\u0947\u0902\u0964 \u0927\u094D\u092F\u093E\u0928 \u092D\u091F\u0915\u0947 \u0924\u094B \u090F\u0915 \u092C\u093E\u0930 \u0909\u0938\u0940 \u092A\u0930 \u0932\u094C\u091F\u0947\u0902\u0964", "\u0915\u0932 \u0907\u0938\u0947 \u0915\u0939\u093E\u0901 \u0906\u091C\u093C\u092E\u093E \u0938\u0915\u0924\u0947 \u0939\u0948\u0902?"], ["Check the evidence", "Choose one recurring worry, such as \u201CMy partner will think I am uninterested.\u201D", "Ask what your partner actually said and what you are guessing. Leave room for an answer you do not yet know.", "What might you ask instead of guessing?", "\u0905\u0928\u0941\u092E\u093E\u0928 \u091C\u093E\u0901\u091A\u0947\u0902", "\u090F\u0915 \u091A\u093F\u0902\u0924\u093E \u091A\u0941\u0928\u0947\u0902, \u091C\u0948\u0938\u0947 \u201C\u0938\u093E\u0925\u0940 \u0938\u094B\u091A\u0947\u0902\u0917\u0947 \u0915\u093F \u092E\u0947\u0930\u0940 \u0930\u0941\u091A\u093F \u0928\u0939\u0940\u0902 \u0939\u0948\u0964\u201D", "\u0938\u094B\u091A\u0947\u0902 \u0915\u093F \u0938\u093E\u0925\u0940 \u0928\u0947 \u0938\u091A \u092E\u0947\u0902 \u0915\u094D\u092F\u093E \u0915\u0939\u093E \u0914\u0930 \u0915\u094D\u092F\u093E \u0906\u092A\u0915\u093E \u0905\u0928\u0941\u092E\u093E\u0928 \u0939\u0948\u0964 \u0905\u0928\u091C\u093E\u0928 \u092C\u093E\u0924 \u0915\u094B \u0916\u0941\u0932\u093E \u091B\u094B\u0921\u093C\u0947\u0902\u0964", "\u0905\u0928\u0941\u092E\u093E\u0928 \u0932\u0917\u093E\u0928\u0947 \u0915\u0940 \u091C\u0917\u0939 \u0915\u094D\u092F\u093E \u092A\u0942\u091B \u0938\u0915\u0924\u0947 \u0939\u0948\u0902?"], ["Write a believable reply", "Recall yesterday\u2019s worry. Imagine a friend telling you the same thing.", "Say one kind, realistic sentence back. Try \u201CI can explain how I feel and ask what works for us.\u201D Adjust it until it feels honest.", "Which part can you act on?", "\u092D\u0930\u094B\u0938\u0947\u092E\u0902\u0926 \u091C\u0935\u093E\u092C", "\u0915\u0932 \u0915\u0940 \u091A\u093F\u0902\u0924\u093E \u092F\u093E\u0926 \u0915\u0930\u0947\u0902\u0964 \u0915\u0932\u094D\u092A\u0928\u093E \u0915\u0930\u0947\u0902 \u0915\u093F \u0926\u094B\u0938\u094D\u0924 \u092F\u0939\u0940 \u092C\u093E\u0924 \u0915\u0939 \u0930\u0939\u093E \u0939\u0948\u0964", "\u090F\u0915 \u0926\u092F\u093E\u0932\u0941 \u0914\u0930 \u0938\u091A\u094D\u091A\u093E \u091C\u0935\u093E\u092C \u0926\u0947\u0902\u0964 \u091C\u0948\u0938\u0947 \u201C\u092E\u0948\u0902 \u0905\u092A\u0928\u0940 \u092D\u093E\u0935\u0928\u093E \u092C\u0924\u093E\u0915\u0930 \u092A\u0942\u091B \u0938\u0915\u0924\u093E \u0939\u0942\u0901 \u0915\u093F \u0939\u092E \u0915\u094D\u092F\u093E \u091A\u093E\u0939\u0947\u0902\u0917\u0947\u0964\u201D \u0907\u0938\u0947 \u0905\u092A\u0928\u0947 \u0936\u092C\u094D\u0926\u094B\u0902 \u092E\u0947\u0902 \u0915\u0939\u0947\u0902\u0964", "\u0915\u093F\u0938 \u0939\u093F\u0938\u094D\u0938\u0947 \u092A\u0930 \u0905\u092E\u0932 \u0915\u0930 \u0938\u0915\u0924\u0947 \u0939\u0948\u0902?"], ["Return after a distraction", "Hold an ordinary object and attend to one physical detail.", "When an unrelated thought appears, quietly name it \u201Ca thought\u201D and return to the detail. Repeat when it happens naturally.", "What was the return like the second time?", "\u0927\u094D\u092F\u093E\u0928 \u092B\u093F\u0930 \u0932\u094C\u091F\u093E\u090F\u0901", "\u0939\u093E\u0925 \u092E\u0947\u0902 \u0915\u094B\u0908 \u0938\u093E\u092E\u093E\u0928\u094D\u092F \u0935\u0938\u094D\u0924\u0941 \u0932\u0947\u0902 \u0914\u0930 \u0909\u0938\u0915\u0940 \u090F\u0915 \u0916\u093E\u0938\u093F\u092F\u0924 \u092E\u0939\u0938\u0942\u0938 \u0915\u0930\u0947\u0902\u0964", "\u0926\u0942\u0938\u0930\u093E \u0935\u093F\u091A\u093E\u0930 \u0906\u090F \u0924\u094B \u0909\u0938\u0947 \u092E\u0928 \u092E\u0947\u0902 \u201C\u090F\u0915 \u0935\u093F\u091A\u093E\u0930\u201D \u0915\u0939\u0947\u0902 \u0914\u0930 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u092A\u0930 \u0932\u094C\u091F\u0947\u0902\u0964 \u0938\u094D\u0935\u093E\u092D\u093E\u0935\u093F\u0915 \u0930\u0942\u092A \u0938\u0947 \u092B\u093F\u0930 \u0939\u094B \u0924\u094B \u0926\u094B\u0939\u0930\u093E\u090F\u0901\u0964", "\u0926\u0942\u0938\u0930\u0940 \u092C\u093E\u0930 \u0932\u094C\u091F\u0928\u093E \u0915\u0948\u0938\u093E \u0932\u0917\u093E?"], ["Plan for a tense moment", "Imagine noticing pressure while close to someone. Choose one body cue that would tell you to pause.", "Rehearse a short sequence: feel your feet, take a comfortable breath, then speak your pause phrase.", "Which step feels easiest to remember?", "\u0926\u092C\u093E\u0935 \u0915\u0947 \u092A\u0932 \u0915\u0940 \u0924\u0948\u092F\u093E\u0930\u0940", "\u0915\u093F\u0938\u0940 \u0915\u0947 \u0915\u0930\u0940\u092C \u0930\u0939\u0924\u0947 \u0939\u0941\u090F \u0926\u092C\u093E\u0935 \u0915\u093E \u090F\u0915 \u092A\u0932 \u0938\u094B\u091A\u0947\u0902\u0964 \u0935\u093F\u0930\u093E\u092E \u0932\u0947\u0928\u0947 \u0915\u093E \u090F\u0915 \u0936\u093E\u0930\u0940\u0930\u093F\u0915 \u0938\u0902\u0915\u0947\u0924 \u091A\u0941\u0928\u0947\u0902\u0964", "\u092A\u0948\u0930 \u092E\u0939\u0938\u0942\u0938 \u0915\u0930\u0947\u0902, \u090F\u0915 \u0938\u0939\u091C \u0938\u093E\u0901\u0938 \u0932\u0947\u0902, \u092B\u093F\u0930 \u0935\u093F\u0930\u093E\u092E \u0935\u093E\u0932\u093E \u0935\u093E\u0915\u094D\u092F \u0915\u0939\u0947\u0902\u0964", "\u0915\u094C\u0928 \u0938\u093E \u0915\u0926\u092E \u092F\u093E\u0926 \u0930\u0916\u0928\u093E \u0906\u0938\u093E\u0928 \u0939\u0948?"], ["Name a preference", "Finish \u201CI feel more comfortable when\u2026\u201D and \u201CToday I would rather skip\u2026\u201D.", "Say each aloud privately. Practise changing your mind with \u201CActually, I would like to stop here.\u201D", "Which preference would you like to share?", "\u0905\u092A\u0928\u0940 \u092A\u0938\u0902\u0926 \u092A\u0939\u091A\u093E\u0928\u0947\u0902", "\u201C\u092E\u0941\u091D\u0947 \u0938\u0939\u091C \u0932\u0917\u0924\u093E \u0939\u0948 \u091C\u092C\u2026\u201D \u0914\u0930 \u201C\u0906\u091C \u092E\u0948\u0902 \u0907\u0938\u0947 \u091B\u094B\u0921\u093C\u0928\u093E \u091A\u093E\u0939\u0942\u0901\u0917\u093E\u2026\u201D \u092A\u0942\u0930\u0947 \u0915\u0930\u0947\u0902\u0964", "\u0905\u0915\u0947\u0932\u0947 \u0926\u094B\u0928\u094B\u0902 \u0915\u0939\u0947\u0902\u0964 \u0930\u093E\u092F \u092C\u0926\u0932\u0928\u093E \u092D\u0940 \u0906\u091C\u093C\u092E\u093E\u090F\u0901: \u201C\u0905\u092C \u092E\u0948\u0902 \u092F\u0939\u0940\u0902 \u0930\u0941\u0915\u0928\u093E \u091A\u093E\u0939\u0942\u0901\u0917\u093E\u0964\u201D", "\u0915\u094C\u0928 \u0938\u0940 \u092A\u0938\u0902\u0926 \u0938\u093E\u091D\u093E \u0915\u0930\u0928\u093E \u091A\u093E\u0939\u0947\u0902\u0917\u0947?"], ["Practise before closeness", "Choose a quiet moment without any plans afterwards. Sit comfortably and notice three gentle breaths.", "Feel one point of contact with the chair. Ask yourself whether you want company, a conversation or time alone.", "What would feel comfortable right now?", "\u0915\u0930\u0940\u092C \u0906\u0928\u0947 \u0938\u0947 \u092A\u0939\u0932\u0947", "\u0910\u0938\u093E \u0936\u093E\u0902\u0924 \u0938\u092E\u092F \u091A\u0941\u0928\u0947\u0902 \u091C\u093F\u0938\u0915\u0947 \u092C\u093E\u0926 \u0915\u0941\u091B \u0915\u0930\u0928\u093E \u091C\u093C\u0930\u0942\u0930\u0940 \u0928 \u0939\u094B\u0964 \u092C\u0948\u0920\u0915\u0930 \u0924\u0940\u0928 \u0938\u0939\u091C \u0938\u093E\u0901\u0938\u0947\u0902 \u092E\u0939\u0938\u0942\u0938 \u0915\u0930\u0947\u0902\u0964", "\u0915\u0941\u0930\u094D\u0938\u0940 \u0915\u0947 \u0938\u094D\u092A\u0930\u094D\u0936 \u092A\u0930 \u0927\u094D\u092F\u093E\u0928 \u0926\u0947\u0902\u0964 \u092A\u0942\u091B\u0947\u0902 \u0915\u093F \u0905\u092D\u0940 \u0938\u093E\u0925, \u092C\u093E\u0924\u091A\u0940\u0924 \u092F\u093E \u0905\u0915\u0947\u0932\u093E \u0938\u092E\u092F \u0915\u094D\u092F\u093E \u091A\u093E\u0939\u0947\u0902\u0917\u0947\u0964", "\u0907\u0938 \u092A\u0932 \u0915\u094D\u092F\u093E \u0938\u0939\u091C \u0932\u0917\u0947\u0917\u093E?"], ["Keep one useful response", "Recall a worry that showed up this week. Try responding first with a balanced sentence, then with attention to a sensation.", "Choose the response that felt more usable. Rehearse it once in a familiar setting.", "When might you use it again?", "\u090F\u0915 \u0924\u0930\u0940\u0915\u093E \u091A\u0941\u0928\u0947\u0902", "\u0907\u0938 \u0938\u092A\u094D\u0924\u093E\u0939 \u0915\u0940 \u090F\u0915 \u091A\u093F\u0902\u0924\u093E \u092F\u093E\u0926 \u0915\u0930\u0947\u0902\u0964 \u092A\u0939\u0932\u0947 \u0938\u0902\u0924\u0941\u0932\u093F\u0924 \u0935\u093E\u0915\u094D\u092F \u0915\u0939\u0947\u0902, \u092B\u093F\u0930 \u0915\u093F\u0938\u0940 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u092A\u0930 \u0927\u094D\u092F\u093E\u0928 \u0926\u0947\u0902\u0964", "\u091C\u094B \u0924\u0930\u0940\u0915\u093E \u0905\u092A\u0928\u093E\u0928\u093E \u0906\u0938\u093E\u0928 \u0932\u0917\u093E \u0909\u0938\u0947 \u091A\u0941\u0928\u0947\u0902\u0964 \u092A\u0930\u093F\u091A\u093F\u0924 \u091C\u0917\u0939 \u092A\u0930 \u090F\u0915 \u092C\u093E\u0930 \u0905\u092D\u094D\u092F\u093E\u0938 \u0915\u0930\u0947\u0902\u0964", "\u0907\u0938\u0947 \u092B\u093F\u0930 \u0915\u092C \u0906\u091C\u093C\u092E\u093E\u090F\u0901\u0917\u0947?"], ["Ask about comfort", "With a willing partner, choose a calm moment. Each finish \u201CI feel close when\u2026\u201D. Listen before answering.", "Alone, rehearse your own answer and a question you would feel comfortable asking later.", "What did you learn or want to ask?", "\u0938\u0939\u091C\u0924\u093E \u092A\u0930 \u092C\u093E\u0924 \u0915\u0930\u0947\u0902", "\u092F\u0926\u093F \u0938\u093E\u0925\u0940 \u091A\u093E\u0939\u0947\u0902 \u0924\u094B \u0936\u093E\u0902\u0924 \u0938\u092E\u092F \u091A\u0941\u0928\u0947\u0902\u0964 \u092C\u093E\u0930\u0940-\u092C\u093E\u0930\u0940 \u0915\u0939\u0947\u0902 \u201C\u092E\u0941\u091D\u0947 \u0915\u0930\u0940\u092C \u092E\u0939\u0938\u0942\u0938 \u0939\u094B\u0924\u093E \u0939\u0948 \u091C\u092C\u2026\u201D\u0964 \u091C\u0935\u093E\u092C \u0938\u0947 \u092A\u0939\u0932\u0947 \u0938\u0941\u0928\u0947\u0902\u0964", "\u0905\u0915\u0947\u0932\u0947 \u0905\u092A\u0928\u0947 \u091C\u0935\u093E\u092C \u0914\u0930 \u092C\u093E\u0926 \u092E\u0947\u0902 \u092A\u0942\u091B\u0928\u0947 \u092F\u094B\u0917\u094D\u092F \u090F\u0915 \u0938\u0935\u093E\u0932 \u0915\u093E \u0905\u092D\u094D\u092F\u093E\u0938 \u0915\u0930\u0947\u0902\u0964", "\u0915\u094D\u092F\u093E \u0938\u0940\u0916\u093E \u092F\u093E \u092A\u0942\u091B\u0928\u093E \u091A\u093E\u0939\u0947\u0902\u0917\u0947?"], ["Try pressure-free touch", "If both adults want to, agree on hand or forearm contact and agree to end there. Either person may stop at any time.", "Take turns noticing temperature or pressure. Alone, explore the texture of a towel against your palm instead.", "Which sensation was easiest to notice?", "\u092C\u093F\u0928\u093E \u0926\u092C\u093E\u0935 \u0915\u093E \u0938\u094D\u092A\u0930\u094D\u0936", "\u0926\u094B\u0928\u094B\u0902 \u0935\u092F\u0938\u094D\u0915 \u091A\u093E\u0939\u0947\u0902 \u0924\u094B \u0939\u093E\u0925 \u092F\u093E \u092C\u093E\u0901\u0939 \u091B\u0942\u0928\u0947 \u092A\u0930 \u0938\u0939\u092E\u0924\u093F \u0932\u0947\u0902 \u0914\u0930 \u0924\u092F \u0915\u0930\u0947\u0902 \u0915\u093F \u0905\u092D\u094D\u092F\u093E\u0938 \u0935\u0939\u0940\u0902 \u0916\u0924\u094D\u092E \u0939\u094B\u0917\u093E\u0964 \u0915\u094B\u0908 \u092D\u0940 \u0915\u092D\u0940 \u092D\u0940 \u0930\u0941\u0915 \u0938\u0915\u0924\u093E \u0939\u0948\u0964", "\u092C\u093E\u0930\u0940-\u092C\u093E\u0930\u0940 \u0924\u093E\u092A\u092E\u093E\u0928 \u092F\u093E \u0926\u092C\u093E\u0935 \u092E\u0939\u0938\u0942\u0938 \u0915\u0930\u0947\u0902\u0964 \u0905\u0915\u0947\u0932\u0947 \u0939\u0925\u0947\u0932\u0940 \u092A\u0930 \u0924\u094C\u0932\u093F\u092F\u0947 \u0915\u0940 \u092C\u0928\u093E\u0935\u091F \u092E\u0939\u0938\u0942\u0938 \u0915\u0930\u0947\u0902\u0964", "\u0915\u094C\u0928 \u0938\u0940 \u0905\u0928\u0941\u092D\u0942\u0924\u093F \u092A\u0939\u091A\u093E\u0928\u0928\u093E \u0906\u0938\u093E\u0928 \u0925\u093E?"], ["Give a small piece of feedback", "If both want to repeat yesterday\u2019s activity, practise asking for one change, such as a lighter touch or a pause. Accept the answer immediately.", "Alone, try two phrases aloud: \u201CA little lighter, please\u201D and \u201CLet\u2019s stop here.\u201D Choose wording you prefer.", "How could you make the request clearer?", "\u091B\u094B\u091F\u093E \u092C\u0926\u0932\u093E\u0935 \u092E\u093E\u0901\u0917\u0947\u0902", "\u0926\u094B\u0928\u094B\u0902 \u0915\u0932 \u0915\u093E \u0905\u092D\u094D\u092F\u093E\u0938 \u0926\u094B\u0939\u0930\u093E\u0928\u093E \u091A\u093E\u0939\u0947\u0902 \u0924\u094B \u0939\u0932\u094D\u0915\u0947 \u0938\u094D\u092A\u0930\u094D\u0936 \u092F\u093E \u0935\u093F\u0930\u093E\u092E \u0915\u093E \u0905\u0928\u0941\u0930\u094B\u0927 \u0915\u0930\u0947\u0902\u0964 \u091C\u0935\u093E\u092C \u0924\u0941\u0930\u0902\u0924 \u0938\u094D\u0935\u0940\u0915\u093E\u0930\u0947\u0902\u0964", "\u0905\u0915\u0947\u0932\u0947 \u0915\u0939\u0947\u0902 \u201C\u091C\u093C\u0930\u093E \u0939\u0932\u094D\u0915\u0947 \u0938\u0947\u201D \u0914\u0930 \u201C\u091A\u0932\u094B \u092F\u0939\u0940\u0902 \u0930\u0941\u0915\u0947\u0902\u0964\u201D \u0905\u092A\u0928\u0947 \u0936\u092C\u094D\u0926 \u091A\u0941\u0928\u0947\u0902\u0964", "\u0905\u0928\u0941\u0930\u094B\u0927 \u0914\u0930 \u0938\u094D\u092A\u0937\u094D\u091F \u0915\u0948\u0938\u0947 \u0939\u094B\u0917\u093E?"], ["Listen and check", "Ask a willing partner to share one preference. Repeat what you heard and invite a correction.", "Alone, imagine hearing \u201CI\u2019d like more time.\u201D Rehearse asking what more time would look like for them.", "What would help you listen without guessing?", "\u0938\u0941\u0928\u0915\u0930 \u092A\u0941\u0937\u094D\u091F\u093F \u0915\u0930\u0947\u0902", "\u0907\u091A\u094D\u091B\u0941\u0915 \u0938\u093E\u0925\u0940 \u0938\u0947 \u090F\u0915 \u092A\u0938\u0902\u0926 \u092C\u0924\u093E\u0928\u0947 \u0915\u094B \u0915\u0939\u0947\u0902\u0964 \u091C\u094B \u0938\u0941\u0928\u093E \u0909\u0938\u0947 \u0926\u094B\u0939\u0930\u093E\u090F\u0901 \u0914\u0930 \u0938\u0941\u0927\u093E\u0930\u0928\u0947 \u0915\u093E \u0905\u0935\u0938\u0930 \u0926\u0947\u0902\u0964", "\u0905\u0915\u0947\u0932\u0947 \u0938\u094B\u091A\u0947\u0902 \u0915\u093F \u0915\u093F\u0938\u0940 \u0928\u0947 \u0915\u0939\u093E \u201C\u092E\u0941\u091D\u0947 \u0925\u094B\u0921\u093C\u093E \u0914\u0930 \u0938\u092E\u092F \u091A\u093E\u0939\u093F\u090F\u0964\u201D \u092A\u0942\u091B\u0928\u0947 \u0915\u093E \u0905\u092D\u094D\u092F\u093E\u0938 \u0915\u0930\u0947\u0902 \u0915\u093F \u0909\u0928\u0915\u0947 \u0932\u093F\u090F \u0907\u0938\u0915\u093E \u0915\u094D\u092F\u093E \u092E\u0924\u0932\u092C \u0939\u0948\u0964", "\u092C\u093F\u0928\u093E \u0905\u0928\u0941\u092E\u093E\u0928 \u0932\u0917\u093E\u090F \u0938\u0941\u0928\u0928\u0947 \u092E\u0947\u0902 \u0915\u094D\u092F\u093E \u092E\u0926\u0926 \u0915\u0930\u0947\u0917\u093E?"], ["Choose closeness together", "Suggest a small shared activity, perhaps a walk or holding hands. Make it easy to decline. Agree that nothing else needs to follow.", "Alone, list two forms of closeness you enjoy and one you would rather skip today.", "Which invitation feels easiest to give?", "\u0938\u093E\u0925 \u0915\u093E \u0924\u0930\u0940\u0915\u093E \u091A\u0941\u0928\u0947\u0902", "\u091F\u0939\u0932\u0928\u0947 \u092F\u093E \u0939\u093E\u0925 \u092A\u0915\u0921\u093C\u0928\u0947 \u091C\u0948\u0938\u0940 \u0917\u0924\u093F\u0935\u093F\u0927\u093F \u0938\u0941\u091D\u093E\u090F\u0901\u0964 \u092E\u0928\u093E \u0915\u0930\u0928\u093E \u0906\u0938\u093E\u0928 \u0930\u0916\u0947\u0902\u0964 \u0924\u092F \u0915\u0930\u0947\u0902 \u0915\u093F \u0907\u0938\u0915\u0947 \u092C\u093E\u0926 \u0915\u0941\u091B \u0914\u0930 \u091C\u093C\u0930\u0942\u0930\u0940 \u0928\u0939\u0940\u0902 \u0939\u0948\u0964", "\u0905\u0915\u0947\u0932\u0947 \u0938\u093E\u0925 \u092C\u093F\u0924\u093E\u0928\u0947 \u0915\u0947 \u0926\u094B \u092A\u0938\u0902\u0926\u0940\u0926\u093E \u0924\u0930\u0940\u0915\u0947 \u0914\u0930 \u0906\u091C \u091B\u094B\u0921\u093C\u0928\u0947 \u092F\u094B\u0917\u094D\u092F \u090F\u0915 \u0924\u0930\u0940\u0915\u093E \u0938\u094B\u091A\u0947\u0902\u0964", "\u0915\u093F\u0938\u0915\u093E \u0928\u093F\u092E\u0902\u0924\u094D\u0930\u0923 \u0926\u0947\u0928\u093E \u0938\u0939\u091C \u0932\u0917\u0947\u0917\u093E?"], ["Rehearse a difficult moment", "Imagine that pressure returns. Practise noticing it, pausing and saying one honest sentence.", "With a willing partner, agree on what a pause could look like. Alone, choose what you would ask for and rehearse the words.", "What would help you feel heard?", "\u0915\u0920\u093F\u0928 \u092A\u0932 \u0915\u093E \u0905\u092D\u094D\u092F\u093E\u0938", "\u0926\u092C\u093E\u0935 \u0932\u094C\u091F\u0928\u0947 \u0915\u0940 \u0915\u0932\u094D\u092A\u0928\u093E \u0915\u0930\u0947\u0902\u0964 \u0909\u0938\u0947 \u092A\u0939\u091A\u093E\u0928\u0947\u0902, \u0930\u0941\u0915\u0947\u0902 \u0914\u0930 \u090F\u0915 \u0938\u091A\u094D\u091A\u093E \u0935\u093E\u0915\u094D\u092F \u0915\u0939\u0947\u0902\u0964", "\u0907\u091A\u094D\u091B\u0941\u0915 \u0938\u093E\u0925\u0940 \u0915\u0947 \u0938\u093E\u0925 \u0924\u092F \u0915\u0930\u0947\u0902 \u0915\u093F \u0935\u093F\u0930\u093E\u092E \u0915\u0948\u0938\u093E \u0939\u094B\u0917\u093E\u0964 \u0905\u0915\u0947\u0932\u0947 \u0938\u094B\u091A\u0947\u0902 \u0915\u093F \u0906\u092A \u0915\u094D\u092F\u093E \u091A\u093E\u0939\u0947\u0902\u0917\u0947 \u0914\u0930 \u0909\u0938\u0915\u0947 \u0936\u092C\u094D\u0926 \u0915\u0939\u0947\u0902\u0964", "\u0938\u0941\u0928\u093E \u0939\u0941\u0906 \u092E\u0939\u0938\u0942\u0938 \u0915\u0930\u0928\u0947 \u092E\u0947\u0902 \u0915\u094D\u092F\u093E \u092E\u0926\u0926 \u0915\u0930\u0947\u0917\u093E?"], ["Choose what comes next", "Review the practices you tried. Pick one attention exercise and one conversation phrase that felt usable.", "Set a time to repeat one next week. You can do this alone or invite a partner. Revisit the lessons whenever helpful.", "What will remind you to practise?", "\u0906\u0917\u0947 \u0915\u0940 \u0930\u093E\u0939", "\u0906\u091C\u093C\u092E\u093E\u090F \u0905\u092D\u094D\u092F\u093E\u0938 \u092F\u093E\u0926 \u0915\u0930\u0947\u0902\u0964 \u0927\u094D\u092F\u093E\u0928 \u0932\u094C\u091F\u093E\u0928\u0947 \u0915\u093E \u090F\u0915 \u0924\u0930\u0940\u0915\u093E \u0914\u0930 \u092C\u093E\u0924\u091A\u0940\u0924 \u0915\u093E \u090F\u0915 \u0938\u0939\u091C \u0935\u093E\u0915\u094D\u092F \u091A\u0941\u0928\u0947\u0902\u0964", "\u0905\u0917\u0932\u0947 \u0938\u092A\u094D\u0924\u093E\u0939 \u0926\u094B\u0939\u0930\u093E\u0928\u0947 \u0915\u093E \u0938\u092E\u092F \u0924\u092F \u0915\u0930\u0947\u0902\u0964 \u0905\u0915\u0947\u0932\u0947 \u0915\u0930\u0947\u0902 \u092F\u093E \u0938\u093E\u0925\u0940 \u0915\u094B \u0906\u092E\u0902\u0924\u094D\u0930\u093F\u0924 \u0915\u0930\u0947\u0902\u0964 \u091C\u093C\u0930\u0942\u0930\u0924 \u092A\u0930 \u092A\u093E\u0920 \u092B\u093F\u0930 \u0916\u094B\u0932\u0947\u0902\u0964", "\u0905\u092D\u094D\u092F\u093E\u0938 \u0915\u0940 \u092F\u093E\u0926 \u0915\u0948\u0938\u0947 \u0926\u093F\u0932\u093E\u090F\u0901\u0917\u0947?"]];
var PRICE = 29900;
var PREVIOUS_PRICE = 49900;
var headers = { "cache-control": "private, no-store", "referrer-policy": "no-referrer", "x-content-type-options": "nosniff" };
function makePage(lang, title, body, status = 200, position = "", sessionScripts = "") {
  const en = lang === "en", toggle = en ? "hi" : "en";
  return new Response('<!doctype html><html lang="' + lang + '"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Quietly \xB7 ' + title + "</title><style>" + STYLE + '</style><header><a href="/?lang=' + lang + '" class="brand"><i class="mark"></i>Quietly</a><a href="?lang=' + toggle + position + '">' + (en ? "\u0939\u093F\u0928\u094D\u0926\u0940" : "English") + '</a></header><main class="member"><h1>' + title + "</h1>" + body + "</main>" + sessionScripts + "</html>", { status, headers: { ...headers, "content-type": "text/html;charset=utf-8" } });
}
var redirect = (url) => new Response(null, { status: 303, headers: { ...headers, location: url } });
async function razor(env, path, data) {
  const response = await fetch("https://api.razorpay.com/v1/" + path, { method: data ? "POST" : "GET", headers: { authorization: "Basic " + btoa(env.RAZORPAY_KEY_ID + ":" + env.RAZORPAY_KEY_SECRET), "content-type": "application/json" }, body: data ? JSON.stringify(data) : void 0 });
  if (!response.ok) throw Error("payment service");
  return response.json();
}
var stdin_default = { async fetch(request, env) {
  const url = new URL(request.url), path = url.pathname, lang = url.searchParams.get("lang") === "hi" ? "hi" : "en", en = lang === "en", t = (a, b) => en ? a : b;
  const member = "/member?lang=" + lang, again = '<p><a href="' + member + '">' + t("Return to my programme", "\u092E\u0947\u0930\u0947 \u0915\u093E\u0930\u094D\u092F\u0915\u094D\u0930\u092E \u092A\u0930 \u0932\u094C\u091F\u0947\u0902") + "</a></p>";
  let sessionScripts = "";
  const page = (lang2, title, body, status = 200, position = "") => makePage(lang2, title, body, status, position, sessionScripts);
  try {
    const config = clerkConfig(env);
    const platformUser = request.headers.get("oai-authenticated-user-id");
    const legacy = !config || cookie(request, "quietly_account") === "legacy";
    const session = cookie(request, "__session");
    const clerkUser = config && session ? await verifiedOwner(session, config.issuer, url.origin) : null;
    if (clerkUser && path !== "/sign-out" && path !== "/sign-in") sessionScripts = clerkScript(config) + "<script>window.Clerk?.load().catch(()=>{})<\/script>";
    const uid = clerkUser || (legacy ? platformUser : null);
    const next = safeMember(url, member);
    const legacyLink = "/legacy-sign-in?lang=" + lang + "&next=" + encodeURIComponent(next);
    const signIn = "/sign-in?lang=" + lang + "&next=" + encodeURIComponent(path === "/member" ? url.pathname + url.search : member);
    const clearLegacy = "quietly_account=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0" + (url.protocol === "https:" ? "; Secure" : "");
    if (path === "/legacy-sign-in" && request.method === "GET") {
      const location = platformUser ? next : "/signin-with-chatgpt?return_to=" + encodeURIComponent(next);
      return new Response(null, { status: 303, headers: { ...headers, location, "set-cookie": clearLegacy.replace("=;", "=legacy;").replace("Max-Age=0", "Max-Age=2592000") } });
    }
    if (path === "/sign-in" && request.method === "GET") {
      if (clerkUser) return redirect(next);
      const alternative = '<p><a target="_top" href="' + legacyLink + '">' + t("Continue with your existing ChatGPT account", "\u0905\u092A\u0928\u0947 \u092E\u094C\u091C\u0942\u0926\u093E ChatGPT \u0916\u093E\u0924\u0947 \u0938\u0947 \u091C\u093E\u0930\u0940 \u0930\u0916\u0947\u0902") + "</a></p>";
      if (!config) return page(lang, t("Sign in to Quietly", "Quietly \u092E\u0947\u0902 \u0938\u093E\u0907\u0928 \u0907\u0928 \u0915\u0930\u0947\u0902"), "<article><p>" + t("Access your course and saved progress.", "\u0905\u092A\u0928\u0947 \u0915\u094B\u0930\u094D\u0938 \u0914\u0930 \u0938\u0939\u0947\u091C\u0940 \u0939\u0941\u0908 \u092A\u094D\u0930\u0917\u0924\u093F \u0924\u0915 \u092A\u0939\u0941\u0901\u091A\u0947\u0902\u0964") + "</p>" + alternative + "</article>");
      const target = JSON.stringify(next).replace(/</g, "\\u003c");
      const widget = '<div id="clerk-signin"></div><p id="auth-status" role="status">' + t("Opening secure sign-in\u2026", "\u0938\u0941\u0930\u0915\u094D\u0937\u093F\u0924 \u0938\u093E\u0907\u0928-\u0907\u0928 \u0916\u0941\u0932 \u0930\u0939\u093E \u0939\u0948\u2026") + "</p>" + clerkScript(config) + '<script>(async()=>{const s=document.getElementById("auth-status");try{await Clerk.load();const target=' + target + ';if(Clerk.session){await Clerk.session.getToken();location.replace(target);return}Clerk.mountSignIn(document.getElementById("clerk-signin"),{routing:"hash",forceRedirectUrl:target,signUpForceRedirectUrl:target});s.hidden=true}catch{s.textContent=' + JSON.stringify(t("Sign-in could not load. Refresh to try again.", "\u0938\u093E\u0907\u0928-\u0907\u0928 \u0932\u094B\u0921 \u0928\u0939\u0940\u0902 \u0939\u0941\u0906\u0964 \u092B\u093F\u0930 \u092A\u094D\u0930\u092F\u093E\u0938 \u0915\u0930\u0947\u0902\u0964")) + "}})()<\/script>";
      return page(lang, t("Sign in to Quietly", "Quietly \u092E\u0947\u0902 \u0938\u093E\u0907\u0928 \u0907\u0928 \u0915\u0930\u0947\u0902"), widget + alternative);
    }
    if (path === "/sign-out" && request.method === "GET") {
      const result = config && !legacy || clerkUser ? page(lang, t("Sign out", "\u0938\u093E\u0907\u0928 \u0906\u0909\u091F"), clerkScript(config) + '<p id="logout-msg">' + t("Signing out\u2026", "\u0938\u093E\u0907\u0928 \u0906\u0909\u091F \u0939\u094B \u0930\u0939\u093E \u0939\u0948\u2026") + '</p><script>(async()=>{try{await Clerk.load();await Clerk.signOut({redirectUrl:"/"})}catch{document.getElementById("logout-msg").textContent="Sign-out failed. Please retry."}})()<\/script>') : redirect("/signout-with-chatgpt?return_to=/");
      result.headers.set("set-cookie", clearLegacy);
      return result;
    }
    if (path === "/" && request.method === "GET") return new Response(HOME.replace("/*SESSION_STATE*/false", uid ? "true" : "false").replace("</body>", sessionScripts + "</body>"), { headers: { ...headers, "content-type": "text/html;charset=utf-8" } });
    if (path === "/mountains.jpg" && request.method === "GET") return new Response(Uint8Array.from(atob(PHOTO), (c) => c.charCodeAt(0)), { headers: { "content-type": "image/jpeg", "cache-control": "public,max-age=86400" } });
    if (!["/member", "/buy", "/complete"].includes(path)) return new Response("Not found", { status: 404 });
    const write = path !== "/member";
    if (request.method !== (write ? "POST" : "GET")) return new Response("Method not allowed", { status: 405 });
    if (write && request.headers.get("origin") !== url.origin) return new Response("Invalid origin", { status: 403 });
    if (!uid) return redirect(signIn);
    const ready = Boolean(env.RAZORPAY_KEY_ID && env.RAZORPAY_KEY_SECRET);
    const mode = env.RAZORPAY_KEY_ID?.startsWith("rzp_test_") ? "test" : "live";
    const db = env.DB, get = () => db.prepare("SELECT * FROM enrolments WHERE owner=? AND mode=?").bind(uid, mode).first();
    let row = await get();
    if (!row && path === "/buy" && ready) {
      await db.prepare("INSERT OR IGNORE INTO enrolments(owner,mode,reference) VALUES(?,?,?)").bind(uid, mode, crypto.randomUUID()).run();
      row = await get();
    }
    let link;
    if (row && !row.paid && ready) {
      const findLink = async () => {
        const list = await razor(env, "payment_links?reference_id=" + encodeURIComponent(row.reference));
        return list.payment_links?.find((item) => item.reference_id === row.reference);
      };
      link = row.link ? await razor(env, "payment_links/" + encodeURIComponent(row.link)) : await findLink();
      if (!link && path === "/buy") {
        try {
          link = await razor(env, "payment_links", { amount: PRICE, currency: "INR", accept_partial: false, reference_id: row.reference, description: "Quietly 21-day programme", callback_url: url.origin + member, callback_method: "get" });
        } catch (error) {
          link = await findLink();
          if (!link) throw error;
        }
      }
      if (link) {
        if (link.reference_id !== row.reference || ![PRICE, PREVIOUS_PRICE].includes(link.amount) || link.currency !== "INR") throw Error("payment mismatch");
        if (!row.link) await db.prepare("UPDATE enrolments SET link=? WHERE owner=? AND mode=? AND reference=?").bind(link.id, uid, mode, row.reference).run();
        if (link.amount === PREVIOUS_PRICE && link.status === "created" && path === "/buy") {
          link = await razor(env, "payment_links/" + encodeURIComponent(link.id) + "/cancel", {});
          if (link.status !== "cancelled") throw Error("retry payment status");
        }
        if (link.status === "paid" && link.amount_paid === link.amount) {
          await db.prepare("UPDATE enrolments SET paid=1 WHERE owner=? AND mode=? AND reference=?").bind(uid, mode, row.reference).run();
          row = await get();
        }
        if (["expired", "cancelled"].includes(link.status)) {
          await db.prepare("UPDATE enrolments SET reference=?,link=NULL WHERE owner=? AND mode=? AND reference=? AND paid=0").bind(crypto.randomUUID(), uid, mode, row.reference).run();
          link = null;
        }
      }
    }
    if (!row?.paid) {
      if (path === "/complete") return new Response("Payment required", { status: 402 });
      if (path === "/buy" && link?.status === "created" && /^https:\/\//.test(link.short_url)) return redirect(link.short_url);
      let message2 = ready ? t("One payment unlocks all 21 practices on this account.", "\u090F\u0915 \u092D\u0941\u0917\u0924\u093E\u0928 \u0938\u0947 \u0907\u0938 \u0916\u093E\u0924\u0947 \u092E\u0947\u0902 \u0938\u092D\u0940 21 \u0905\u092D\u094D\u092F\u093E\u0938 \u0916\u0941\u0932\u0947\u0902\u0917\u0947\u0964") : t("Checkout is currently unavailable. You can still use the free practices.", "\u092D\u0941\u0917\u0924\u093E\u0928 \u0905\u092D\u0940 \u0909\u092A\u0932\u092C\u094D\u0927 \u0928\u0939\u0940\u0902 \u0939\u0948\u0964 \u092E\u0941\u092B\u093C\u094D\u0924 \u0905\u092D\u094D\u092F\u093E\u0938 \u0916\u0941\u0932\u0947 \u0939\u0948\u0902\u0964");
      return page(lang, t("Your programme", "\u0906\u092A\u0915\u093E \u0915\u093E\u0930\u094D\u092F\u0915\u094D\u0930\u092E"), "<article><strong>" + t("21 days \xB7 \u20B9299 once", "21 \u0926\u093F\u0928 \xB7 \u20B9299 \u090F\u0915 \u092C\u093E\u0930") + "</strong><p>" + message2 + "</p>" + (ready ? '<form method="post" action="/buy?lang=' + lang + '"><button class="primary">' + t("Continue to payment", "\u092D\u0941\u0917\u0924\u093E\u0928 \u0915\u0930\u0947\u0902") + "</button></form>" : "") + '<p><a href="/sign-out?lang=' + lang + '">' + t("Sign out", "\u0938\u093E\u0907\u0928 \u0906\u0909\u091F") + "</a></p></article>" + (link ? "<p>" + t("Already paid? Refresh to check your payment.", "\u092D\u0941\u0917\u0924\u093E\u0928 \u0915\u0930 \u091A\u0941\u0915\u0947 \u0939\u0948\u0902? \u0938\u094D\u0925\u093F\u0924\u093F \u091C\u093E\u0901\u091A\u0928\u0947 \u0915\u0947 \u0932\u093F\u090F \u092A\u0947\u091C \u0926\u094B\u092C\u093E\u0930\u093E \u0916\u094B\u0932\u0947\u0902\u0964") + "</p>" + again : ""));
    }
    if (path === "/buy") return redirect(member);
    let day = Number(url.searchParams.get("day") || 0);
    if (!Number.isInteger(day) || day < 0 || day > 21 || !day && path === "/complete") return new Response("Invalid day", { status: 400 });
    if (path === "/complete") {
      const bit = 1 << day - 1;
      await db.prepare("UPDATE enrolments SET progress=progress | ? WHERE owner=? AND mode=? AND paid=1").bind(bit, uid, mode).run();
      return redirect(member);
    }
    const done = (i) => (row.progress & 1 << i) !== 0, title = (i) => LESSONS[i][en ? 0 : 4], dayName = t("Day ", "\u0926\u093F\u0928 ");
    if (day) {
      const index = day - 1, lesson = LESSONS[index], offset = en ? 0 : 4;
      const step = Number(url.searchParams.get("step") || 1);
      if (![1, 2, 3].includes(step)) return new Response("Invalid step", { status: 400 });
      const route = member + "&day=" + day + "&step=";
      const stage = [t("Begin", "\u0936\u0941\u0930\u0941\u0906\u0924"), t("Practise", "\u0905\u092D\u094D\u092F\u093E\u0938"), t("Reflect privately", "\u092E\u0928 \u092E\u0947\u0902 \u0935\u093F\u091A\u093E\u0930 \u0915\u0930\u0947\u0902")][step - 1];
      const back = step > 1 ? '<a href="' + route + (step - 1) + '">' + t("Previous step", "\u092A\u093F\u091B\u0932\u093E \u0915\u0926\u092E") + "</a>" : "";
      const forward = step < 3 ? '<a class="cta" href="' + route + (step + 1) + '">' + t("Next step", "\u0905\u0917\u0932\u093E \u0915\u0926\u092E") + "</a>" : done(index) ? again : '<form method="post" action="/complete?lang=' + lang + "&day=" + day + '"><button class="primary">' + t("Mark day complete", "\u0926\u093F\u0928 \u092A\u0942\u0930\u093E \u0915\u0930\u0947\u0902") + "</button></form>";
      return page(lang, title(index), '<article><span class="eyebrow">' + dayName + day + " / 21 \xB7 " + stage + '</span><progress value="' + step + '" max="3"></progress><p class="step">' + lesson[offset + step] + '</p><div class="actions">' + back + forward + "</div></article>" + again, 200, "&day=" + day + "&step=" + step);
    }
    const nextLesson = LESSONS.findIndex((_, i) => !done(i)), count = LESSONS.filter((_, i) => done(i)).length;
    const weeks = [t("Notice pressure", "\u0926\u092C\u093E\u0935 \u092A\u0939\u091A\u093E\u0928\u0947\u0902"), t("Respond to worry", "\u091A\u093F\u0902\u0924\u093E \u0915\u093E \u091C\u0935\u093E\u092C \u0926\u0947\u0902"), t("Connect at your pace", "\u0905\u092A\u0928\u0940 \u0917\u0924\u093F \u0938\u0947 \u091C\u0941\u0921\u093C\u0947\u0902")];
    const library = weeks.map((name, k) => "<details " + (k === Math.floor(Math.max(0, nextLesson) / 7) ? "open" : "") + "><summary>" + t("Week ", "\u0938\u092A\u094D\u0924\u093E\u0939 ") + (k + 1) + " \xB7 " + name + "</summary>" + LESSONS.slice(k * 7, k * 7 + 7).map((_, j) => {
      const i = k * 7 + j;
      return '<a class="row" href="' + member + "&day=" + (i + 1) + '"><span>' + dayName + (i + 1) + " \xB7 " + title(i) + "</span><span>" + (done(i) ? "\u2713" : "\u25B7") + "</span></a>";
    }).join("") + "</details>").join("");
    return page(lang, t("Your practice library", "\u0906\u092A\u0915\u0947 \u0905\u092D\u094D\u092F\u093E\u0938"), '<article><span class="eyebrow">' + t("Course progress", "\u0915\u094B\u0930\u094D\u0938 \u0915\u0940 \u092A\u094D\u0930\u0917\u0924\u093F") + "</span><p>" + count + " / 21 " + t("complete", "\u092A\u0942\u0930\u0947") + '</p><progress value="' + count + '" max="21"></progress>' + (nextLesson >= 0 ? '<a class="cta" href="' + member + "&day=" + (nextLesson + 1) + '">' + t("Continue", "\u091C\u093E\u0930\u0940 \u0930\u0916\u0947\u0902") + " \xB7 " + title(nextLesson) + "</a>" : "") + '</article><section class="faq"><h2>' + t("Your 21 days", "\u0906\u092A\u0915\u0947 21 \u0926\u093F\u0928") + "</h2>" + library + '</section><p><a target="_top" href="/sign-out?lang=' + lang + '">' + t("Sign out", "\u0938\u093E\u0907\u0928 \u0906\u0909\u091F") + "</a></p>");
  } catch {
    return page(lang, t("Please try again", "\u0915\u0943\u092A\u092F\u093E \u092B\u093F\u0930 \u0915\u094B\u0936\u093F\u0936 \u0915\u0930\u0947\u0902"), "<p>" + t("We could not load your account or confirm your payment right now. If you already paid, return to your programme to check access.", "\u0905\u092D\u0940 \u0916\u093E\u0924\u0947 \u092F\u093E \u092D\u0941\u0917\u0924\u093E\u0928 \u0915\u0940 \u092A\u0941\u0937\u094D\u091F\u093F \u0928\u0939\u0940\u0902 \u0939\u094B \u0938\u0915\u0940\u0964 \u092D\u0941\u0917\u0924\u093E\u0928 \u0915\u0930 \u091A\u0941\u0915\u0947 \u0939\u0948\u0902 \u0924\u094B \u0915\u093E\u0930\u094D\u092F\u0915\u094D\u0930\u092E \u092A\u0930 \u0932\u094C\u091F\u0915\u0930 \u0938\u094D\u0925\u093F\u0924\u093F \u091C\u093E\u0901\u091A\u0947\u0902\u0964") + "</p>" + again, 503);
  }
} };
export {
  stdin_default as default
};
