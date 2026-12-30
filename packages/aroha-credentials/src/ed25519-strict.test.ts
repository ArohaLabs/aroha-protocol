// Copyright (c) 2026 Aroha Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * The platform path and the JavaScript path are one rule: whatever the
 * platform accepts, the library accepts, and both refuse the malformed cases.
 */

import { describe, it, expect, vi, afterEach } from "vitest";
import * as ed from "@noble/ed25519";
import { verifyEd25519, verifyEd25519InJs, isWeakEd25519Key } from "./ed25519-strict.js";

const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const P = 2n ** 255n - 19n;
const hex = (s: string) => new Uint8Array(Buffer.from(s, "hex"));
const le = (n: bigint) => { const b = new Uint8Array(32); for (let i = 0; i < 32; i++) { b[i] = Number(n & 255n); n >>= 8n; } return b; };
const fromLe = (b: Uint8Array) => b.reduceRight((a, x) => (a << 8n) | BigInt(x), 0n);
const join = (a: Uint8Array, b: Uint8Array) => { const o = new Uint8Array(64); o.set(a); o.set(b, 32); return o; };
const attempt = (p: Promise<boolean>) => p.catch(() => false);

// RFC 8032 §7.1, TEST 1 to 3.
const RFC = [
  ["d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a", "", "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"],
  ["3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c", "72", "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"],
  ["fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025", "af82", "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"],
].map(([k, m, s]) => ({ key: hex(k), msg: hex(m), sig: hex(s) }));

afterEach(() => { vi.restoreAllMocks(); vi.resetModules(); });

describe("verifyEd25519", () => {
  it("runs on the platform's Ed25519 here, so the comparisons below compare two implementations", async () => {
    const spy = vi.spyOn(globalThis.crypto.subtle, "verify");
    expect(await verifyEd25519(RFC[0].sig, RFC[0].msg, RFC[0].key)).toBe(true);
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it.each(RFC)("accepts the RFC 8032 vectors on both paths", async ({ key, msg, sig }) => {
    expect(await verifyEd25519(sig, msg, key)).toBe(true);
    expect(await verifyEd25519InJs(sig, msg, key)).toBe(true);
  });

  it("gives the same answer as the library on 60 random signatures and one flipped bit in each part", async () => {
    for (let i = 0; i < 60; i++) {
      const priv = ed.utils.randomPrivateKey();
      const key = await ed.getPublicKeyAsync(priv);
      const msg = crypto.getRandomValues(new Uint8Array(1 + i));
      const sig = await ed.signAsync(msg, priv);
      const flip = (b: Uint8Array, at: number) => { const c = new Uint8Array(b); c[at] ^= 1 << (i % 8); return c; };
      const cases: [Uint8Array, Uint8Array, Uint8Array, boolean][] = [
        [sig, msg, key, true],
        [flip(sig, i % 32), msg, key, false],
        [flip(sig, 32 + (i % 32)), msg, key, false],
        [sig, flip(msg, i % msg.length), key, false],
        [sig, msg, flip(key, i % 32), false],
      ];
      for (const [s, m, k, want] of cases) {
        expect(await attempt(verifyEd25519(s, m, k))).toBe(want);
        expect(await attempt(verifyEd25519InJs(s, m, k))).toBe(want);
      }
    }
  }, 30_000);

  it("refuses S + L, the second spelling of a good signature", async () => {
    const { key, msg, sig } = RFC[1];
    const again = join(sig.slice(0, 32), le(fromLe(sig.slice(32)) + L));
    expect(await attempt(verifyEd25519(again, msg, key))).toBe(false);
    expect(await attempt(verifyEd25519InJs(again, msg, key))).toBe(false);
  });

  it("refuses every non-canonical key, and never hands one to the platform", async () => {
    const spy = vi.spyOn(globalThis.crypto.subtle, "importKey");
    for (let y = P; y < 2n ** 255n; y++) {
      for (const sign of [0, 0x80]) {
        const key = le(y); key[31] |= sign;
        expect(await attempt(verifyEd25519(RFC[0].sig, RFC[0].msg, key))).toBe(false);
      }
    }
    expect(spy).not.toHaveBeenCalled();
  });

  it("refuses small-order keys", async () => {
    const identity = le(1n);
    expect(isWeakEd25519Key(identity)).toBe(true);
    expect(await verifyEd25519(join(identity, le(0n)), new Uint8Array([1]), identity)).toBe(false);
  });

  it.each([[31, 64], [33, 64], [32, 63], [32, 65], [0, 0]])("refuses a %i-byte key with a %i-byte signature", async (k, s) => {
    expect(await attempt(verifyEd25519(new Uint8Array(s).fill(7), new Uint8Array(1), new Uint8Array(k).fill(7)))).toBe(false);
  });

  it("never accepts what the library refuses, when R carries a small-order component", async () => {
    // Built from the signer's own scalar: only the key's holder can do this.
    const torsion = ed.ExtendedPoint.fromHex(hex("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"), true);
    const scalar = 98765432109876543210n;
    const key = ed.ExtendedPoint.BASE.multiply(scalar).toRawBytes();
    const msg = new Uint8Array([1, 2, 3]);
    const r = 12345678901234567890n;
    const R = ed.ExtendedPoint.BASE.multiply(r).add(torsion).toRawBytes();
    const k = ed.etc.mod(fromLe(await ed.etc.sha512Async(R, key, msg)), L);
    const sig = join(R, le(ed.etc.mod(r + k * scalar, L)));
    const platform = await attempt(verifyEd25519(sig, msg, key));
    const js = await attempt(verifyEd25519InJs(sig, msg, key));
    expect(js).toBe(true);
    expect(platform).toBe(false);
  });

  it("falls back to the library where the platform has no Ed25519, and asks only once", async () => {
    vi.resetModules();
    const fresh = await import("./ed25519-strict.js");
    const spy = vi.spyOn(globalThis.crypto.subtle, "importKey").mockRejectedValue(new DOMException("no", "NotSupportedError"));
    for (const { key, msg, sig } of RFC) expect(await fresh.verifyEd25519(sig, msg, key)).toBe(true);
    expect(await fresh.verifyEd25519(RFC[0].sig, RFC[1].msg, RFC[0].key)).toBe(false);
    expect(spy).toHaveBeenCalledTimes(1);
  });
});
