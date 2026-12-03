import { create } from "@zitadel/client";
import { AuthRequestSchema } from "@zitadel/proto/zitadel/oidc/v2/authorization_pb";
import { IdentityProviderSchema, IdentityProviderType } from "@zitadel/proto/zitadel/settings/v2/login_settings_pb";
import { afterEach, describe, expect, it, vi } from "vitest";
import { getIdpLocaleAllowlist } from "./deployment";
import { getVisibleIdentityProviders } from "./idp-locale-visibility";
import { getAuthRequest } from "./zitadel";

vi.mock("./zitadel", () => ({ getAuthRequest: vi.fn() }));

const envName = "ZITADEL_LOGIN_IDP_LOCALE_ALLOWLIST";
const serviceConfig = { baseUrl: "https://login.example.test", instanceHost: "instance.example.test" };
const yandex = create(IdentityProviderSchema, { id: "yandex-id", name: "Renamed", type: IdentityProviderType.YANDEX });
const vk = create(IdentityProviderSchema, { id: "vk-id", name: "Renamed", type: IdentityProviderType.VKID });
const generic = create(IdentityProviderSchema, { id: "open-id", type: IdentityProviderType.OIDC });
const unsupported = create(IdentityProviderSchema, { id: "unknown-id", type: 999 as IdentityProviderType });
const baseline = [vk, generic, yandex];
const config = JSON.stringify({ client: { [yandex.id]: ["en"], [vk.id]: ["RU-ru"], [generic.id]: [] } });

function allowlist(raw = config) {
  vi.stubEnv(envName, raw);
}

function authRequest(uiLocales: string[], clientId = "client", id = "request") {
  vi.mocked(getAuthRequest).mockResolvedValue(createAuthResponse(uiLocales, clientId, id));
}

function createAuthResponse(uiLocales: string[], clientId: string, id: string): Awaited<ReturnType<typeof getAuthRequest>> {
  return {
    $typeName: "zitadel.oidc.v2.GetAuthRequestResponse",
    authRequest: create(AuthRequestSchema, { id, clientId, uiLocales }),
  };
}

function visible(identityProviders = baseline, requestId: string | undefined = "oidc_request") {
  return getVisibleIdentityProviders({ identityProviders, requestId, serviceConfig });
}

afterEach(() => {
  vi.unstubAllEnvs();
  vi.resetAllMocks();
});

describe("Login V2 IdP locale visibility", () => {
  it("normalizes configured tags to supported languages without losing client or provider IDs", () => {
    allowlist(JSON.stringify({ client: { [vk.id]: ["RU-ru", "ru", "zh-Hant-TW"], [generic.id]: [] } }));
    expect(getIdpLocaleAllowlist()).toEqual(new Map([["client", new Map([[vk.id, new Set(["ru", "zh"])]])]]));
  });

  it.each([
    undefined,
    "",
    "{}",
    "null",
    "[]",
    '{"client":',
    '{"client":null}',
    '{"client":{"a":["en--US"]}}',
    '{"client":{"a":["xx"]}}',
    '{"client":{"a":[1]}}',
    '{"client":{"a":"ru"}}',
    '{"client":{"a":["ru"],"b":null}}',
    " ".repeat(16_385),
  ])("ignores absent or malformed config %# without a lookup", async (raw) => {
    vi.stubEnv(envName, raw);
    expect(await visible()).toBe(baseline);
    expect(getAuthRequest).not.toHaveBeenCalled();
  });

  it("uses the first well-formed recognizable tag in the matching OIDC request and preserves order", async () => {
    allowlist();
    authRequest(["en--US", "xx", "rU-RU", "en"]);
    expect(await visible()).toEqual([vk, generic]);
    expect(getAuthRequest).toHaveBeenCalledExactlyOnceWith({ serviceConfig, authRequestId: "request" });
  });

  it("treats a provider missing from the allowlist as unrestricted", async () => {
    allowlist(JSON.stringify({ client: { [vk.id]: ["ru"] } }));
    authRequest(["en-US"]);
    expect(await visible()).toEqual([generic, yandex]);
  });

  it("falls back when the only surviving entry cannot render a button", async () => {
    allowlist(JSON.stringify({ client: { [vk.id]: ["ru"], [yandex.id]: ["ru"] } }));
    authRequest(["en"]);
    const eligible = [vk, unsupported, yandex];
    expect(await visible(eligible)).toBe(eligible);
  });

  it("does not invent providers from an empty eligible list", async () => {
    allowlist();
    expect(await visible([])).toEqual([]);
    expect(getAuthRequest).not.toHaveBeenCalled();
  });

  it.each(["", "saml_request", "device_request", "oidc_", "oidc_ ", "request"])(
    "does not look up unusable request ID %s",
    async (id) => {
      allowlist();
      expect(await visible(baseline, id)).toBe(baseline);
      expect(getAuthRequest).not.toHaveBeenCalled();
    },
  );

  it.each([
    [["en"], "other", "request"],
    [["en"], "client", "wrong-request"],
    [[], "client", "request"],
    [["en-@", "ru-12345-12345", "xx-YY"], "client", "request"],
  ] as const)("keeps the baseline for unusable request hints %#", async (uiLocales, clientId, id) => {
    allowlist();
    authRequest([...uiLocales], clientId, id);
    expect(await visible()).toBe(baseline);
  });

  it("keeps the baseline when the OIDC request is absent or the lookup fails", async () => {
    allowlist();
    vi.mocked(getAuthRequest)
      .mockResolvedValueOnce({ $typeName: "zitadel.oidc.v2.GetAuthRequestResponse" })
      .mockRejectedValueOnce(new Error("request expired"));
    expect(await visible()).toBe(baseline);
    expect(await visible()).toBe(baseline);
  });
});
