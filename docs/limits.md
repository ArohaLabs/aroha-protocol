<!-- Copyright (c) 2026 Aroha Labs
     SPDX-License-Identifier: Apache-2.0 -->

# What Aroha Does Not Protect Against

**Owner:** @projectmed99 · **Last reviewed:** 2026-12-30 · **Review:** each release, or when the threat model changes

A valid mandate shows that a person allowed an action of this kind, within these limits, and that the agent holding it was the one named. It does not show that the action is a good idea, that the agent understood the person, or that the machine it runs on is healthy.

Use this page to decide what else you need.

## Outside what a mandate can do

| Risk scenario | What Aroha does | What you still need |
|---|---|---|
| **A wrong decision.** The agent books the wrong date, within budget | Nothing: the action is allowed | A person's approval for costly or permanent steps, model evaluation, clear task limits |
| **Misled agent.** Text the agent reads changes what it tries to do | Limits the damage to what the mandate allows. It does not detect the misleading text | Narrow mandates, input filtering, approval after untrusted content is read |
| **Untrustworthy tool.** The tool returns false data or misuses what it is sent | Records that the call was made or refused, with a hash of its arguments. It does not judge the answer | Vetting of tools, output checks, separate accounts |
| **Data leaving through an allowed action.** The agent may send email, and sends something private | Checks that sending is allowed. It does not read the content for secrets | Data-loss controls, recipient lists, approval |
| **Compromised machine.** Someone else controls the host where the agent or its keys live | Nothing on that host can be relied on | Hardware-backed keys, sandboxing, patching, monitoring |
| **An action that goes around the check.** The agent has another way to reach the tool | Nothing: only calls that reach a verifier are checked | Keep the tool's credentials at the enforcing service, never with the agent |
| **Effects that cannot be undone.** A message was sent, a fee was charged | Sagas send and track cancellations. A provider can refuse | Put permanent steps last, and approve them |
| **A bad actor with a real grant.** The person authorised an agent that turns out to be harmful | Limits it to the grant, records it, and can revoke it | Care about whom you authorise, short lifetimes |

## Limits of the checks themselves

- **Revocation is only as fast as the check.** A verifier that caches answers honours a revoked mandate until the cache entry expires. A verifier that does not check revocation honours it until the mandate expires. Short lifetimes are the backstop.
- **A stolen key can sign.** Whoever holds an agent's private key can use every mandate granted to that agent, and pass on narrower ones, until the mandates are revoked or expire. Whoever holds a person's key can grant new ones. Keep keys in an OS keystore or hardware, rotate through the key event log, and see [Key management](security/key-management.md) and [Incident response](security/incident-response.md).
- **You choose whom to trust.** A chain that verifies proves who signed the root. It does not prove that this root should be trusted. A verifier must be told which roots it accepts (`expectedRoot`, `trustedRoots`), for example from an enrolled customer account. Without that, any agent can sign itself a root.
- **Limits need shared memory.** A spending cap over several calls holds only if every verifier charges the same ledger. An in-memory ledger covers one process.
- **Receipts prove what was signed, not what happened in the world.** A receipt that says "booked" is the signer's statement.
- **No independent security review has been done.** Status: [Trust page](trust.md#security).

## When you do not need Aroha

If the agent, its tools and the people using it all sit inside one company with one identity provider, the tools you have are probably enough:

| You need | Use |
|---|---|
| To sign an agent in and give it short-lived, scoped access | OAuth 2.1, and token exchange (RFC 8693) for acting on someone's behalf |
| To decide centrally whether a call is allowed | OPA, Cedar or your API gateway's policy engine |
| A signed statement that one service issues and another checks | A JWT |
| To approve or block one agent's local tool calls | Your MCP client's permissions, or [`@aroha-sdk/mcp-guard`](https://github.com/ArohaLabs/aroha-protocol/tree/main/packages/aroha-mcp-guard), which needs no protocol and no keys |

Aroha is worth its cost when at least one of these is true:

- The work crosses a company boundary, so the last tool cannot ask your policy engine.
- An agent hands work to another agent, and each one must hold less authority than the one before, without asking a central server.
- Someone outside your company has to check later who allowed an action.

It adds to OAuth and a policy engine rather than replacing them: OAuth connects the agent, the policy engine decides local rules, and the mandate carries one person's limits past the edge of both.

A capability token format (Biscuit, UCAN, macaroons) also narrows as it is passed on. If that is all you need, one of them is a smaller dependency. Aroha adds identity with key rotation, revocation, spending ledgers and receipts around the token.

## Related

- [What Aroha is (and is not)](positioning.md)
- [Threat model](security/threat-model.md)
- [Production hardening](security/hardening.md)
