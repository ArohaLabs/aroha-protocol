// Copyright (c) 2026 Aroha Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * One Ed25519 verification rule for every mandate signature.
 *
 * WHY. The library's default follows ZIP 215, which accepts encodings RFC 8032
 * does not, and it multiplies by the cofactor. OpenSSL, which the Python SDK
 * uses, does neither. On an ordinary key the two agree. On a small-order key
 * they do not, and with the identity point as the key a signature verifies
 * for EVERY message, so anyone could sign as that identity. Verification here
 * is RFC 8032 strict, and small-order keys are refused outright, in both SDKs.
 *
 * SPEED. Checking a signature in JavaScript costs milliseconds, and a chain
 * has one per link. The platform's own Ed25519 (Web Crypto: Node.js, Workers,
 * current browsers) is many times faster, so it is used when it is there. The
 * library is the fallback for a platform that does not offer Ed25519.
 *
 * SAME RULE EITHER WAY. Anything the platform accepts, the library accepts:
 * the platform checks [S]B = R + [k]A exactly, the library checks it after
 * multiplying by the cofactor, and the canonical-key check below removes the
 * one case where a platform could be looser. The reverse is not exact. A
 * signer who deliberately builds R from a small-order component can make a
 * signature the library accepts and the platform (like the Python SDK)
 * refuses. RFC 8032 allows both, only the key's holder can do it, and the
 * refusal is the safe side.
 *
 * Imports only @noble/* and uses globalThis.crypto, so it is safe in the
 * Worker entry.
 */

import * as ed from "@noble/ed25519";

/** Small-order points and their non-canonical spellings, as lower-case hex. */
const WEAK_KEYS = new Set([
  "0000000000000000000000000000000000000000000000000000000000000000",
  "0000000000000000000000000000000000000000000000000000000000000080",
  "0100000000000000000000000000000000000000000000000000000000000000",
  "0100000000000000000000000000000000000000000000000000000000000080",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
  "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
  "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
  "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
]);

/** True when `publicKey` is a small-order point, which no real key is. */
export function isWeakEd25519Key(publicKey: Uint8Array): boolean {
  return WEAK_KEYS.has(Buffer.from(publicKey).toString("hex"));
}

/**
 * True when the key's y coordinate is written in its one canonical form,
 * y < 2^255 - 19. RFC 8032 (5.1.3) refuses the others; some platforms do not.
 */
function isCanonicalKey(publicKey: Uint8Array): boolean {
  if ((publicKey[31] & 0x7f) !== 0x7f) return true;
  for (let i = 30; i > 0; i--) if (publicKey[i] !== 0xff) return true;
  return publicKey[0] < 0xed;
}

/** null until the first use shows whether this platform has Ed25519. */
let platformHasEd25519: boolean | null = null;

/** The platform's answer, or null when the platform has no Ed25519. */
async function verifyWithPlatform(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean | null> {
  const subtle = globalThis.crypto?.subtle;
  if (platformHasEd25519 === false || !subtle) return null;
  let key;
  try {
    key = await subtle.importKey("raw", new Uint8Array(publicKey), { name: "Ed25519" }, false, ["verify"]);
  } catch (err) {
    // Only "I do not know this algorithm" selects the fallback. Any other
    // error is about this key: let the library give its answer for it, and
    // keep using the platform for the next one.
    if ((err as { name?: string }).name === "NotSupportedError") platformHasEd25519 = false;
    return null;
  }
  platformHasEd25519 = true;
  return subtle.verify({ name: "Ed25519" }, key, new Uint8Array(signature), new Uint8Array(message));
}

/** The library's answer. Exported for the tests that compare the two. */
export async function verifyEd25519InJs(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
  if (isWeakEd25519Key(publicKey)) return false;
  return ed.verifyAsync(signature, message, publicKey, { zip215: false });
}

/** RFC 8032 strict verification. Refuses a small-order key. May throw on malformed input. */
export async function verifyEd25519(signature: Uint8Array, message: Uint8Array, publicKey: Uint8Array): Promise<boolean> {
  if (isWeakEd25519Key(publicKey)) return false;
  // Wrong lengths and non-canonical keys go to the library, which refuses them.
  if (publicKey.length === 32 && signature.length === 64 && isCanonicalKey(publicKey)) {
    const answer = await verifyWithPlatform(signature, message, publicKey);
    if (answer !== null) return answer;
  }
  return verifyEd25519InJs(signature, message, publicKey);
}
