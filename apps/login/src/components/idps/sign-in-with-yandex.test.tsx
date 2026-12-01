import { cleanup, render, screen } from "@testing-library/react";
import { NextIntlClientProvider } from "next-intl";
import { afterEach, describe, expect, test, vi } from "vitest";
import en from "../../../locales/en.json";
import ru from "../../../locales/ru.json";
import { SignInWithYandex } from "./sign-in-with-yandex";

afterEach(() => {
  cleanup();
  vi.unstubAllEnvs();
});

// 1x1 transparent PNG
const PNG_DATA_URI =
  "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";

function renderButton(props: React.ComponentProps<typeof SignInWithYandex> = {}, locale = "en") {
  return render(
    <NextIntlClientProvider locale={locale} messages={locale === "ru" ? ru : en}>
      <SignInWithYandex {...props} />
    </NextIntlClientProvider>,
  );
}

describe("<SignInWithYandex />", () => {
  test.each([
    ["en", "Yandex ID"],
    ["ru", "Яндекс ID"],
  ])("shows the official button text (%s)", (locale, label) => {
    renderButton({}, locale);

    expect(screen.getByRole("button", { name: label })).toHaveTextContent(label);
    expect(screen.getByText(label)).toHaveAttribute("data-i18n-key", "idp.signInWithYandex");
  });

  test("keeps the official text when the IdP has its own name", () => {
    renderButton({ name: "Corporate Yandex" });

    expect(screen.getByRole("button")).toHaveTextContent("Yandex ID");
    expect(screen.queryByText("Corporate Yandex")).toBeNull();
  });

  test.each([
    ["no custom icon", undefined],
    ["a valid custom icon", PNG_DATA_URI],
    ["javascript: URL", "javascript:alert(1)"],
    ["https: URL", "https://example.com/icon.png"],
    ["data:text/html", "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="],
  ])("renders only the local official logo with %s", (_label, icon) => {
    vi.stubEnv("NEXT_PUBLIC_BASE_PATH", "/ui/v2/login");
    const { container } = renderButton(icon === undefined ? {} : { icon });
    const images = container.querySelectorAll("svg, img");
    const button = screen.getByRole("button", { name: "Yandex ID" });

    expect(images).toHaveLength(1);
    expect(images[0]).toHaveAttribute("src", "/ui/v2/login/idp/yandex.svg");
    expect(images[0]).toHaveAttribute("alt", "");
    expect(button).not.toHaveAttribute("icon");
    expect(button).toHaveAttribute("type", "submit");
  });

  test("positions the label beside the icon as in the Google button", () => {
    const { container } = renderButton();
    const iconSlot = container.querySelector("img")?.parentElement;
    const labelSlot = screen.getByText("Yandex ID").parentElement;

    expect(iconSlot).toHaveClass("flex h-12 w-12 items-center justify-center", { exact: true });
    expect(labelSlot).toHaveClass("ml-4", { exact: true });
    expect(iconSlot?.nextElementSibling).toBe(labelSlot);
  });

  test("preserves overriding children and form association", () => {
    const { container } = renderButton({ children: "Continue", form: "login-form" });

    expect(screen.getByRole("button", { name: "Continue" })).toHaveAttribute("form", "login-form");
    expect(container.querySelector("svg, img")).toBeNull();
  });
});
