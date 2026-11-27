import { cleanup, render, screen } from "@testing-library/react";
import { NextIntlClientProvider } from "next-intl";
import { afterEach, describe, expect, test } from "vitest";
import en from "../../../locales/en.json";
import ru from "../../../locales/ru.json";
import { SignInWithYandex } from "./sign-in-with-yandex";

afterEach(cleanup);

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
    ["en", "Sign in with Yandex ID"],
    ["ru", "Войти с Яндекс ID"],
  ])("shows the official button text (%s)", (locale, label) => {
    renderButton({}, locale);

    expect(screen.getByRole("button")).toHaveTextContent(label);
    expect(screen.getByText(label)).toHaveAttribute("data-i18n-key", "idp.signInWithYandex");
  });

  test("keeps the official text when the IdP has its own name", () => {
    renderButton({ name: "Corporate Yandex" });

    expect(screen.getByRole("button")).toHaveTextContent("Sign in with Yandex ID");
    expect(screen.queryByText("Corporate Yandex")).toBeNull();
  });

  // no official asset has been supplied: the button must not carry a drawn stand-in
  test("is text only without a custom icon", () => {
    const { container } = renderButton();

    expect(container.querySelector("svg, img")).toBeNull();
    expect(screen.getByRole("button")).toHaveAttribute("type", "submit");
  });

  test("shows a custom IdP icon as an img only", () => {
    const { container } = renderButton({ icon: PNG_DATA_URI });

    expect(container.querySelectorAll("img")).toHaveLength(1);
    expect(container.querySelector("img")).toHaveAttribute("src", PNG_DATA_URI);
    expect(container.querySelector("img")).toHaveAttribute("alt", "");
    expect(screen.getByRole("button")).not.toHaveAttribute("icon");
  });

  test.each([
    ["javascript: URL", "javascript:alert(1)"],
    ["https: URL", "https://example.com/icon.png"],
    ["data:text/html", "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="],
  ])("renders no img for a %s icon", (_label, icon) => {
    const { container } = renderButton({ icon });

    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByRole("button")).toHaveTextContent("Sign in with Yandex ID");
  });
});
