import { loadMostRecentSession } from "@/lib/server/session";
import { getActiveIdentityProviders, getAuthRequest, getLoginSettings } from "@/lib/server/zitadel";
import { cleanup, render, screen } from "@testing-library/react";
import { create } from "@zitadel/client";
import { AuthRequestSchema } from "@zitadel/proto/zitadel/oidc/v2/authorization_pb";
import { SessionSchema } from "@zitadel/proto/zitadel/session/v2/session_pb";
import {
  IdentityProviderSchema,
  IdentityProviderType,
  LoginSettingsSchema,
} from "@zitadel/proto/zitadel/settings/v2/login_settings_pb";
import { NextIntlClientProvider } from "next-intl";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import en from "../../../locales/en.json";
import AuthenticatorPage from "./authenticator/set/page";
import IdpPage from "./idp/page";
import LoginNamePage from "./loginname/page";
import RegisterPage from "./register/page";

vi.mock("@/lib/server/zitadel", () => ({
  getActiveIdentityProviders: vi.fn(),
  getAuthRequest: vi.fn(),
  getBrandingSettings: vi.fn(),
  getDefaultOrg: vi.fn(),
  getLegalAndSupportSettings: vi.fn(),
  getLoginSettings: vi.fn(),
  getPasswordComplexitySettings: vi.fn(),
  getUserByID: vi.fn(async () => ({})),
  listAuthenticationMethodTypes: vi.fn(async () => ({ authMethodTypes: [] })),
}));
vi.mock("@/lib/server/service-url", () => ({ getServiceConfig: () => ({ serviceConfig }) }));
vi.mock("@/lib/server/session", () => ({ loadMostRecentSession: vi.fn() }));
vi.mock("@/lib/server/cookies", () => ({ getSessionCookieById: vi.fn() }));
vi.mock("@/lib/server/verify-helper", () => ({ checkUserVerification: async () => true }));
vi.mock("@/lib/actions/idp", () => ({ redirectToIdp: vi.fn() }));
vi.mock("next/headers", () => ({ headers: async () => new Headers({ "accept-language": "en", cookie: "NEXT_LOCALE=en" }) }));
vi.mock("@/components/dynamic-theme", () => ({ DynamicTheme: ({ children }: { children: React.ReactNode }) => children }));
vi.mock("@/components/register-form", () => ({ RegisterForm: () => null }));
vi.mock("@/components/username-form", () => ({ UsernameForm: () => <input aria-label="Username" /> }));
vi.mock("@/components/choose-authenticator-to-setup", () => ({ ChooseAuthenticatorToSetup: () => null }));
vi.mock("@/components/user-avatar", () => ({ UserAvatar: () => null }));
vi.mock("@/components/back-button", () => ({ BackButton: () => null }));

const serviceConfig = { baseUrl: "https://login.example.test" };
const yandex = create(IdentityProviderSchema, {
  id: "yandex",
  name: "Yandex",
  type: IdentityProviderType.YANDEX,
  options: { isCreationAllowed: true },
});
const vk = create(IdentityProviderSchema, { id: "vk", name: "VK", type: IdentityProviderType.VKID });
const generic = create(IdentityProviderSchema, {
  id: "generic",
  name: "Generic",
  type: IdentityProviderType.OIDC,
  options: { isAutoCreation: true },
});
const unsupported = create(IdentityProviderSchema, { id: "unsupported", type: 999 as IdentityProviderType });
const searchParams = Promise.resolve({ requestId: "oidc_request", organization: "org", loginName: "user" });

async function renderPage(Page: typeof IdpPage) {
  const page = await Page({ searchParams });
  return render(
    <NextIntlClientProvider locale="en" messages={en}>
      {page}
    </NextIntlClientProvider>,
  );
}

function providerIds(container: HTMLElement) {
  return Array.from(container.querySelectorAll<HTMLInputElement>('form input[name="id"]'), ({ value }) => value);
}

beforeEach(() => {
  vi.stubEnv("ZITADEL_LOGIN_IDP_LOCALE_ALLOWLIST", '{"client":{"yandex":["en"],"vk":["ru"],"generic":["ru"]}}');
  vi.mocked(getAuthRequest).mockResolvedValue({
    $typeName: "zitadel.oidc.v2.GetAuthRequestResponse",
    authRequest: create(AuthRequestSchema, { id: "request", clientId: "client", uiLocales: ["ru-RU"] }),
  });
  vi.mocked(getLoginSettings).mockResolvedValue(
    create(LoginSettingsSchema, { allowExternalIdp: true, allowLocalAuthentication: true }),
  );
  vi.mocked(loadMostRecentSession).mockResolvedValue(
    create(SessionSchema, {
      id: "session",
      factors: { user: { id: "user", loginName: "user", organizationId: "org" } },
    }),
  );
  vi.mocked(getActiveIdentityProviders).mockResolvedValue({
    $typeName: "zitadel.settings.v2.GetActiveIdentityProvidersResponse",
    identityProviders: [yandex, vk, unsupported, generic],
  });
});

afterEach(() => {
  cleanup();
  vi.unstubAllEnvs();
  vi.clearAllMocks();
});

describe("locale visibility at Login V2 render boundaries", () => {
  it.each([
    ["loginname", LoginNamePage, ["vk", "generic"]],
    ["idp", IdpPage, ["vk", "generic"]],
    ["register", RegisterPage, ["generic"]],
    ["authenticator/set", AuthenticatorPage, ["vk", "generic"]],
  ] as const)("renders eligible matching buttons in %s", async (path, Page, expected) => {
    const { container } = await renderPage(Page);
    expect(providerIds(container)).toEqual(expected);
    expect(getAuthRequest).toHaveBeenCalledExactlyOnceWith({ serviceConfig, authRequestId: "request" });
    expect(getActiveIdentityProviders).toHaveBeenCalledExactlyOnceWith(
      path === "authenticator/set"
        ? { serviceConfig, orgId: "org", linking_allowed: true }
        : { serviceConfig, orgId: "org" },
    );
    if (path === "loginname") {
      expect(screen.getByRole("textbox", { name: "Username" })).toBeVisible();
    }
  });

  it("falls back only to registration-eligible providers when the locale matches an ineligible provider", async () => {
    vi.stubEnv("ZITADEL_LOGIN_IDP_LOCALE_ALLOWLIST", '{"client":{"yandex":["en"],"vk":["ru"],"generic":["de"]}}');
    const { container } = await renderPage(RegisterPage);
    expect(providerIds(container)).toEqual(["yandex", "generic"]);
  });
});
