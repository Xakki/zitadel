import { cleanup, render, screen } from "@testing-library/react";
import { NextIntlClientProvider } from "next-intl";
import { afterEach, describe, expect, test } from "vitest";
import en from "../../../locales/en.json";
import ru from "../../../locales/ru.json";
import { SignInWithVKID } from "./sign-in-with-vkid";

afterEach(cleanup);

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

    expect(screen.getByRole("button")).toHaveTextContent(/^VK ID$/);
    expect(screen.getByText("VK ID")).toHaveAttribute("data-i18n-key", "idp.signInWithVKID");
  });

  test("keeps the label when the IdP has its own name", () => {
    renderButton({ name: "Corporate VK" });

    expect(screen.getByRole("button")).toHaveTextContent(/^VK ID$/);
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
    expect(screen.getByRole("button")).not.toHaveAttribute("icon");
  });

  test("renders no img for an unsafe icon", () => {
    const { container } = renderButton({ icon: "https://example.com/icon.png" });

    expect(container.querySelector("img")).toBeNull();
  });
});
