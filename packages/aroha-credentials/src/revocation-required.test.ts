// Copyright (c) 2026 Aroha Labs
// SPDX-License-Identifier: Apache-2.0

/**
 * verifyMandateChain does not accept silence about revocation: the caller
 * passes a hook, or `null` to say that revocation is not checked.
 */

import { describe, it, expect } from "vitest";
import { generateKeyPair, generateDid } from "@aroha-sdk/core";
import { issueIntentMandate, verifyMandateChain } from "./mandate.js";

const human = await generateKeyPair();
const humanDid = generateDid(human.publicKey);
const agentDid = generateDid((await generateKeyPair()).publicKey);
const m = await issueIntentMandate(humanDid, agentDid, { spendLimitUsd: 100 }, human.privateKey, 60_000);

describe("verifyMandateChain: revocation must be stated", () => {
  it.each([
    ["no options", undefined],
    ["options without the hook", { expectedRoot: humanDid }],
    ["the hook set to undefined", { expectedRoot: humanDid, isRevoked: undefined }],
  ])("refuses a good token with %s", async (_name, opts) => {
    const r = await verifyMandateChain(m.token, undefined, opts);
    expect(r).toEqual({ valid: false, reason: expect.stringContaining("isRevoked is required") });
  });

  it("accepts it with null, and with a hook that says no", async () => {
    expect((await verifyMandateChain(m.token, undefined, { isRevoked: null })).valid).toBe(true);
    expect((await verifyMandateChain(m.token, undefined, { isRevoked: async () => false })).valid).toBe(true);
  });

  it("refuses when the hook says revoked, or fails", async () => {
    expect((await verifyMandateChain(m.token, undefined, { isRevoked: async () => true })).reason).toMatch(/revoked/);
    expect((await verifyMandateChain(m.token, undefined, { isRevoked: async () => { throw new Error("down"); } })).valid).toBe(false);
  });
});
