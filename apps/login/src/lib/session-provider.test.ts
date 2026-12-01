import { getSessionProvider } from "@/lib/session-provider";
import { create, timestampFromMs } from "@zitadel/client";
import { SessionSchema } from "@zitadel/proto/zitadel/session/v2/session_pb";
import { expect, test } from "vitest";

const verifiedAt = timestampFromMs(1000);
const verified = create(SessionSchema, { id: "session-1", factors: { intent: { verifiedAt } } });
const provider = { name: "Company SSO" };

test("projects a provider only from the verified external factor's own session cookie", () => {
  expect(getSessionProvider(verified, { id: "session-1", provider })).toBe(provider);
  expect(getSessionProvider(verified, { id: "other-session", provider })).toBeUndefined();
  expect(getSessionProvider(verified, { id: "session-1" })).toBeUndefined();
  expect(getSessionProvider(verified)).toBeUndefined();
});

test("does not present a provider on local-only, unverified or synthesized sessions", () => {
  const cookie = { id: "session-1", provider };
  for (const factors of [{ password: { verifiedAt } }, { intent: {} }, { user: { loginName: "user" } }]) {
    expect(getSessionProvider(create(SessionSchema, { id: cookie.id, factors }), cookie)).toBeUndefined();
  }
});