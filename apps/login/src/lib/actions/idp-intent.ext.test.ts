// Fork: callback processing for Yandex ID and VK ID. The login has no per-type email rule: the API
// decides whether an email is verified (Yandex: verified; VK ID: not verified unless the IdP option
// assume_email_verified is on) and the login only follows that decision. The intents below have the
// create_user shape the API builds for these providers.
import { processIDPCallback } from "@/lib/actions/idp-intent";
import { createIdpFlowProof } from "@/lib/server/idp-flow-proof";
import { AutoLinkingOption, IDPType } from "@zitadel/proto/zitadel/idp/v2/idp_pb";
import { beforeEach, describe, expect, test, vi } from "vitest";

vi.mock("next/headers", () => ({ headers: vi.fn(async () => ({})) }));

vi.mock("@zitadel/client", () => ({
  create: vi.fn((_schema: unknown, data: unknown) => data),
  timestampDate: vi.fn(),
  ConnectError: class extends Error {},
  Code: { AlreadyExists: 6 },
}));

vi.mock("@/lib/server/service-url", () => ({
  getServiceConfig: vi.fn(() => ({ serviceConfig: { baseUrl: "https://api.example.com" } })),
}));

vi.mock("@/lib/server/zitadel", () => ({
  retrieveIDPIntent: vi.fn(),
  getIDPByID: vi.fn(),
  updateUser: vi.fn(),
  addIDPLink: vi.fn(),
  listUsers: vi.fn(),
  createUser: vi.fn(),
  getLoginSettings: vi.fn(),
  getOrgsByDomain: vi.fn(),
  getActiveIdentityProviders: vi.fn(),
  getUserByID: vi.fn(),
  getDefaultOrg: vi.fn(),
  getSession: vi.fn(),
}));

vi.mock("@/lib/server/idp-session", () => ({ createNewSessionFromIdpIntent: vi.fn() }));
vi.mock("@/lib/server/idp-linking", () => ({ validateIDPLinkingPermissions: vi.fn(async () => true) }));
vi.mock("@/lib/server/instance-roles", () => ({ syncInstanceRolesFromIdpIntent: vi.fn() }));
vi.mock("@/lib/server/enrollment-guard", () => ({ getEnrollmentAuthorizationError: vi.fn() }));
vi.mock("@/lib/server/cookies", () => ({ getSessionCookieById: vi.fn() }));
vi.mock("next-intl/server", () => ({ getTranslations: vi.fn(async () => (key: string) => key) }));
vi.mock("@/lib/server/fingerprint", () => ({
  getBindingIdCookie: vi.fn(async () => ({ name: "bindingId", value: "fp123" })),
}));

const PROVIDERS = ["yandex", "vkid"] as const;

function intentFor({ username, email, verified }: { username: string; email: string; verified: boolean }) {
  return {
    idpInformation: { idpId: "idp123", userId: "external-12345", userName: username },
    userId: "",
    userAction: {
      case: "createUser",
      value: {
        username,
        userType: {
          case: "human",
          value: {
            profile: { givenName: "Ivan", familyName: "Petrov" },
            email: {
              email,
              verification: verified ? { case: "isVerified", value: true } : { case: "sendCode", value: {} },
            },
          },
        },
      },
    },
  };
}

const existingUser = {
  userId: "existing-user",
  details: { resourceOwner: "org123" },
  type: { case: "human", value: { email: { email: "ivan@example.com", isVerified: true } } },
};

describe("processIDPCallback for Yandex ID and VK ID", () => {
  async function mocks() {
    return {
      zitadel: vi.mocked(await import("@/lib/server/zitadel")),
      session: vi.mocked(await import("@/lib/server/idp-session")),
    };
  }

  async function givenIntent(
    intent: ReturnType<typeof intentFor>,
    options: { autoLinking?: AutoLinkingOption; isAutoCreation?: boolean; isCreationAllowed?: boolean },
    type?: IDPType,
  ) {
    const { zitadel } = await mocks();
    zitadel.retrieveIDPIntent.mockResolvedValue(intent as any);
    zitadel.getIDPByID.mockResolvedValue({ id: "idp123", type, config: { options } } as any);
  }

  function callback(provider: string, flowFingerprint = createIdpFlowProof("fp123")) {
    return processIDPCallback({ provider, id: "intent1", token: "token1", organization: "org123", flowFingerprint });
  }

  beforeEach(async () => {
    vi.clearAllMocks();
    vi.stubEnv("ZITADEL_SESSION_COOKIE_SECRET", "test-session-cookie-secret-at-least-32-chars");
    const { zitadel, session } = await mocks();
    zitadel.listUsers.mockResolvedValue({ result: [existingUser] } as any);
    zitadel.addIDPLink.mockResolvedValue({} as any);
    zitadel.createUser.mockResolvedValue({ id: "new-user" } as any);
    session.createNewSessionFromIdpIntent.mockResolvedValue({ redirect: "/signedin" });
  });

  test("Yandex ID: a verified email links the single verified user and signs in", async () => {
    await givenIntent(
      intentFor({ username: "ivan", email: "ivan@example.com", verified: true }),
      { autoLinking: AutoLinkingOption.EMAIL },
      IDPType.IDP_TYPE_YANDEX,
    );

    await expect(callback("vkid")).resolves.toEqual({ redirect: "/signedin" });

    const { zitadel, session } = await mocks();
    expect(zitadel.listUsers).toHaveBeenCalledWith({
      serviceConfig: { baseUrl: "https://api.example.com" },
      email: "ivan@example.com",
      organizationId: "org123",
    });
    expect(zitadel.addIDPLink).toHaveBeenCalledWith({
      serviceConfig: { baseUrl: "https://api.example.com" },
      idp: { id: "idp123", userId: "external-12345", userName: "ivan" },
      userId: "existing-user",
    });
    expect(session.createNewSessionFromIdpIntent).toHaveBeenCalledWith(
      expect.objectContaining({ userId: "existing-user", provider: "yandex" }),
    );
  });

  test("Yandex ID: a verified email does not link a user whose own email is unverified", async () => {
    await givenIntent(intentFor({ username: "ivan", email: "ivan@example.com", verified: true }), {
      autoLinking: AutoLinkingOption.EMAIL,
    });
    const { zitadel, session } = await mocks();
    zitadel.listUsers.mockResolvedValue({
      result: [{ ...existingUser, type: { case: "human", value: { email: { isVerified: false } } } }],
    } as any);

    const result = await callback("yandex");

    expect(result.redirect).toContain("/idp/yandex/account-not-found?");
    expect(zitadel.addIDPLink).not.toHaveBeenCalled();
    expect(session.createNewSessionFromIdpIntent).not.toHaveBeenCalled();
  });

  test("VK ID: an unverified email is never looked up or linked", async () => {
    await givenIntent(intentFor({ username: "ivan@example.com", email: "ivan@example.com", verified: false }), {
      autoLinking: AutoLinkingOption.EMAIL,
    });

    const result = await callback("vkid");

    expect(result.redirect).toContain("/idp/vkid/account-not-found?");
    const { zitadel, session } = await mocks();
    expect(zitadel.listUsers).not.toHaveBeenCalled();
    expect(zitadel.addIDPLink).not.toHaveBeenCalled();
    expect(session.createNewSessionFromIdpIntent).not.toHaveBeenCalled();
  });

  test("VK ID: auto-creation passes the email on as unverified", async () => {
    await givenIntent(intentFor({ username: "ivan@other.test", email: "ivan@other.test", verified: false }), {
      autoLinking: AutoLinkingOption.EMAIL,
      isAutoCreation: true,
    });

    await expect(callback("vkid")).resolves.toEqual({ redirect: "/signedin" });

    const { zitadel } = await mocks();
    expect(zitadel.listUsers).not.toHaveBeenCalled();
    const request = zitadel.createUser.mock.calls[0][0].request as any;
    expect(request.userType.value.email.verification.case).toBe("sendCode");
  });

  test("VK ID: links by email when the API reports it verified (assume_email_verified)", async () => {
    await givenIntent(intentFor({ username: "ivan@example.com", email: "ivan@example.com", verified: true }), {
      autoLinking: AutoLinkingOption.EMAIL,
    });

    await expect(callback("vkid")).resolves.toEqual({ redirect: "/signedin" });

    const { zitadel } = await mocks();
    expect(zitadel.addIDPLink).toHaveBeenCalledWith(expect.objectContaining({ userId: "existing-user" }));
  });

  test("VK ID without an email: no email lookup, registration is pre-filled with vk_<user_id>", async () => {
    await givenIntent(intentFor({ username: "vk_12345", email: "", verified: false }), {
      autoLinking: AutoLinkingOption.EMAIL,
      isCreationAllowed: true,
    });

    const result = await callback("vkid");

    const [path, query] = result.redirect!.split("?");
    expect(path).toBe("/idp/vkid/complete-registration");
    expect(new URLSearchParams(query).get("idpUserName")).toBe("vk_12345");
    expect(new URLSearchParams(query).has("email")).toBe(false);
    const { zitadel } = await mocks();
    expect(zitadel.listUsers).not.toHaveBeenCalled();
    expect(zitadel.addIDPLink).not.toHaveBeenCalled();
  });

  test.each(PROVIDERS)("%s: a proof from another browser is rejected before the intent is read", async (provider) => {
    const result = await callback(provider, createIdpFlowProof("other-browser"));

    expect(result.redirect).toContain(`/idp/${provider}/failure?`);
    expect(result.redirect).toContain("error=flow_mismatch");
    const { zitadel } = await mocks();
    expect(zitadel.retrieveIDPIntent).not.toHaveBeenCalled();
  });

  test.each(PROVIDERS)("%s: a missing proof is rejected before the intent is read", async (provider) => {
    const result = await processIDPCallback({ provider, id: "intent1", token: "token1" });

    expect(result.redirect).toContain("error=flow_mismatch");
    const { zitadel } = await mocks();
    expect(zitadel.retrieveIDPIntent).not.toHaveBeenCalled();
  });
});
