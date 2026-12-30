// Copyright (c) 2026 Aroha Labs
// SPDX-License-Identifier: Apache-2.0
//
// Offline verification cost of a mandate chain, by depth and by concurrency.
// No network: content-addressed did:aroha:z DIDs resolve locally. Revocation is
// NOT checked here (isRevoked: null); add your hook's own latency on top.
// One process. Run after `npm run build`:  npm run benchmark:b6
import os from "node:os";
import { generateKeyPair, generateDid } from "@aroha-sdk/core";
import { issueIntentMandate, attenuateToPayment, verifyMandateChain } from "@aroha-sdk/credentials";

process.removeAllListeners("warning");
const MAX = 8, N = 1000, CONCURRENCY = [1, 16, 64];
const party = async () => { const k = await generateKeyPair(); return { did: generateDid(k.publicKey), key: k.privateKey }; };
const people = await Promise.all(Array.from({ length: MAX + 1 }, party));
const constraints = { spendLimitUsd: 500, merchantCategory: "4511" };

const tokens = [await issueIntentMandate(people[0].did, people[1].did, constraints, people[0].key, 3_600_000)];
for (let i = 1; i < MAX; i++) tokens.push(await attenuateToPayment(tokens[i - 1], people[i + 1].did, constraints, people[i].key));

const check = async (links) => {
  const r = await verifyMandateChain(tokens[links - 1].token, undefined, { expectedRoot: people[0].did, expectedGrantee: people[links].did, isRevoked: null });
  if (!r.valid || !r.chainVerified) throw new Error(`${links}-link chain did not verify: ${r.reason}`);
};
const q = (t, p) => Number(t[Math.floor(p * t.length)].toFixed(3));

const depth = [];
for (const links of [1, 2, 4, 8]) {
  for (let i = 0; i < 200; i++) await check(links);
  const t = [];
  for (let i = 0; i < N; i++) { const s = performance.now(); await check(links); t.push(performance.now() - s); }
  t.sort((a, b) => a - b);
  depth.push({ links, tokenBytes: Buffer.byteLength(tokens[links - 1].token), p50ms: q(t, 0.5), p95ms: q(t, 0.95), p99ms: q(t, 0.99) });
}

const concurrency = [];
for (const inFlight of CONCURRENCY) {
  const t = []; let left = 2 * N;
  const start = performance.now();
  await Promise.all(Array.from({ length: inFlight }, async () => {
    while (left-- > 0) { const s = performance.now(); await check(2); t.push(performance.now() - s); }
  }));
  const seconds = (performance.now() - start) / 1000;
  t.sort((a, b) => a - b);
  concurrency.push({ links: 2, inFlight, perSecond: Math.round(t.length / seconds), p50ms: q(t, 0.5), p99ms: q(t, 0.99) });
}

console.log(JSON.stringify({
  node: process.version, platform: `${os.platform()}/${os.arch()}`, cpu: os.cpus()[0]?.model.trim(), iterations: N,
  processes: 1, network: "none", revocation: "not checked", depth, concurrency,
}, null, 2));
