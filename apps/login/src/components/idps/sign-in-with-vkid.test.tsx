import { cleanup, render, screen } from "@testing-library/react";
import { NextIntlClientProvider } from "next-intl";
import { afterEach, describe, expect, test, vi } from "vitest";
import en from "../../../locales/en.json";
import ru from "../../../locales/ru.json";
import { SignInWithVKID } from "./sign-in-with-vkid";

afterEach(() => {
  cleanup();
  vi.unstubAllEnvs();
});

// 1x1 transparent PNG
const PNG_DATA_URI =
  "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";

function renderButton(props: React.ComponentProps<typeof SignInWithVKID> = {}, locale = "en") {
  return render(
    <NextIntlClientProvider locale={locale} messages={locale === "ru" ? ru : en}>
      <SignInWithVKID {...props} />
    </NextIntlClientProvider>,
  );
}

describe("<SignInWithVKID />", () => {
  test.each(["en", "ru"])("shows the VK ID label (%s)", (locale) => {
    renderButton({}, locale);

    expect(screen.getByRole("button", { name: "VK ID" })).toHaveTextContent(/^VK ID$/);
    expect(screen.getByText("VK ID")).toHaveAttribute("data-i18n-key", "idp.signInWithVKID");
  });

  test("keeps the label when the IdP has its own name", () => {
    renderButton({ name: "Corporate VK" });

    expect(screen.getByRole("button")).toHaveTextContent(/^VK ID$/);
  });

  test.each([
    ["no custom icon", undefined],
    ["a valid custom icon", PNG_DATA_URI],
    ["an external custom icon", "https://example.com/icon.png"],
  ])("renders only the local official logo with %s", (_name, icon) => {
    vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/ui/v2/login");
    const { container } = renderButton({ icon });
    const images = container.querySelectorAll("svg, img");
    const button = screen.getByRole("button", { name: "VK ID" });

    expect(images).toHaveLength(1);
    expect(images[0]).toHaveAttribute("src", "/ui/v2/login/idp/vkid.svg");
    expect(images[0]).toHaveAttribute("alt", "");
    expect(button).not.toHaveAttribute("icon");
    expect(button).toHaveAttribute("type", "submit");
  });

  test("preserves overriding children and form association", () => {
    const { container } = renderButton({ children: "Continue", form: "login-form" });

    expect(screen.getByRole("button", { name: "Continue" })).toHaveAttribute("form", "login-form");
    expect(container.querySelector("svg, img")).toBeNull();
  });

  test("positions the label beside the icon as in the Google button", () => {
    const { container } = renderButton();
    const iconSlot = container.querySelector("img")?.parentElement;
    const labelSlot = screen.getByText("VK ID").parentElement;

    expect(iconSlot).toHaveClass("flex h-12 w-12 items-center justify-center", { exact: true });
    expect(labelSlot).toHaveClass("ml-4", { exact: true });
    expect(iconSlot?.nextElementSibling).toBe(labelSlot);
  });
});
