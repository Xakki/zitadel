// Fork: starting a Yandex ID or VK ID flow keeps the IdP flow proof.
import { redirectToIdp } from "@/lib/actions/idp";
import { createIdpFlowProof, isIdpFlowProofValid } from "@/lib/server/idp-flow-proof";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";

vi.mock("next/headers", () => ({ headers: vi.fn(async () => ({})) }));

vi.mock("next/navigation", () => ({
  redirect: vi.fn((url: string) => {
    throw new Error(`REDIRECT: ${url}`);
  }),
}));

vi.mock("@/lib/server/cookies", () => ({ getSessionCookieById: vi.fn() }));
vi.mock("@/lib/server/service-url", () => ({
  getServiceConfig: vi.fn(() => ({ serviceConfig: { baseUrl: "https://api.example.com" } })),
}));
vi.mock("@/lib/server/host", () => ({ getPublicHost: vi.fn(() => "login.example.com") }));
vi.mock("@/lib/server/zitadel", () => ({
  startIdentityProviderFlow: vi.fn(),
  startLDAPIdentityProviderFlow: vi.fn(),
}));
vi.mock("@/lib/server/fingerprint", () => ({ addIdpFlowProof: vi.fn() }));

describe("redirectToIdp for Yandex ID and VK ID", () => {
  beforeEach(async () => {
    vi.clearAllMocks();
    vi.stubEnv("ZITADEL_SESSION_COOKIE_SECRET", "test-session-cookie-secret-at-least-32-chars");

    // the real helper reads the binding id cookie, here the browser binding id is "fp123"
    const { addIdpFlowProof } = await import("@/lib/server/fingerprint");
    vi.mocked(addIdpFlowProof).mockImplementation(async (params, linkToSessionId) => {
      params.set("flowFingerprint", createIdpFlowProof("fp123", linkToSessionId));
    });

    const { startIdentityProviderFlow } = await import("@/lib/server/zitadel");
    vi.mocked(startIdentityProviderFlow).mockResolvedValue({ url: "https://idp.example.com/authorize" });
  });

  afterEach(() => {
    vi.unstubAllEnvs();
  });

  test.each(["yandex", "vkid"])("%s: success and failure URL carry a proof bound to this browser", async (slug) => {
    const formData = new FormData();
    formData.append("id", "idp123");
    formData.append("provider", slug);

    await expect(redirectToIdp(undefined, formData)).rejects.toThrow("REDIRECT: https://idp.example.com/authorize");

    const { startIdentityProviderFlow } = await import("@/lib/server/zitadel");
    const { successUrl, failureUrl } = vi.mocked(startIdentityProviderFlow).mock.calls[0][0].urls as {
      successUrl: string;
      failureUrl: string;
    };
    expect(new URL(successUrl).pathname).toMatch(new RegExp(`/idp/${slug}/process$`));
    expect(new URL(failureUrl).pathname).toMatch(new RegExp(`/idp/${slug}/failure$`));
    for (const url of [successUrl, failureUrl]) {
      const proof = new URL(url).searchParams.get("flowFingerprint") ?? undefined;
      expect(isIdpFlowProofValid(proof, "fp123")).toBe(true);
      expect(isIdpFlowProofValid(proof, "other-browser")).toBe(false);
    }
  });
});
