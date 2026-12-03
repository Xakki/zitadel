// Fork: native Yandex ID and VK ID buttons in the provider list.
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { create } from "@zitadel/client";
import { IdentityProviderSchema, IdentityProviderType } from "@zitadel/proto/zitadel/settings/v2/login_settings_pb";
import { NextIntlClientProvider } from "next-intl";
import { afterEach, beforeEach, describe, expect, test, vi } from "vitest";
import en from "../../locales/en.json";
import { SignInWithIdp } from "./sign-in-with-idp";

const { redirectToIdp } = vi.hoisted(() => ({ redirectToIdp: vi.fn() }));
vi.mock("@/lib/actions/idp", () => ({ redirectToIdp }));

const identityProviders = [
  create(IdentityProviderSchema, { id: "yandex-1", name: "Yandex", type: IdentityProviderType.YANDEX }),
  create(IdentityProviderSchema, { id: "unsupported", type: 999 as IdentityProviderType }),
  create(IdentityProviderSchema, { id: "vk-1", name: "My VK", type: IdentityProviderType.VKID }),
];

function renderList() {
  return render(
    <NextIntlClientProvider locale="en" messages={en}>
      <SignInWithIdp identityProviders={identityProviders} requestId="oidc_123" organization="org1" />
    </NextIntlClientProvider>,
  );
}

describe("<SignInWithIdp /> with Yandex ID and VK ID", () => {
  beforeEach(() => {
    redirectToIdp.mockReset();
    redirectToIdp.mockResolvedValue({});
  });
  afterEach(cleanup);

  test("renders a labelled button for each supported provider", () => {
    renderList();

    expect(screen.getAllByRole("button").map((button) => button.textContent)).toEqual(["Yandex ID", "VK ID"]);
  });

  // redirectToIdp is the only start path that adds the IdP flow proof, so the buttons must submit through it
  test.each([
    ["Yandex ID", "yandex-1", "yandex"],
    ["VK ID", "vk-1", "vkid"],
  ])("%s submits to redirectToIdp with its slug", async (label, id, slug) => {
    renderList();

    fireEvent.click(screen.getByRole("button", { name: label }));

    await waitFor(() => expect(redirectToIdp).toHaveBeenCalledTimes(1));
    const formData = redirectToIdp.mock.calls[0][1] as FormData;
    expect(formData.get("id")).toBe(id);
    expect(formData.get("provider")).toBe(slug);
    expect(formData.get("requestId")).toBe("oidc_123");
    expect(formData.get("organization")).toBe("org1");
  });
});
