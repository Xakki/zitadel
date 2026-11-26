import { afterEach, describe, expect, test } from "vitest";

import { cleanup, render, screen } from "@testing-library/react";

import { SignInWithGeneric } from "./sign-in-with-generic";

afterEach(cleanup);

// 1x1 transparent PNG
const PNG_DATA_URI =
  "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=";
// <svg xmlns="http://www.w3.org/2000/svg"/>
const SVG_DATA_URI = "data:image/svg+xml;base64,PHN2ZyB4bWxucz0iaHR0cDovL3d3dy53My5vcmcvMjAwMC9zdmciLz4=";

describe("<SignInWithGeneric />", () => {
  test("renders the given name", () => {
    render(<SignInWithGeneric name="My IdP" />);
    expect(screen.getByText("My IdP")).toBeInTheDocument();
  });

  test.each([
    ["png", PNG_DATA_URI],
    ["svg", SVG_DATA_URI],
  ])("renders an img for a valid %s data URI", (_type, icon) => {
    const { container } = render(<SignInWithGeneric name="My IdP" icon={icon} />);

    const img = container.querySelector("img");
    expect(img).not.toBeNull();
    expect(img).toHaveAttribute("src", icon);
    expect(img).toHaveAttribute("alt", "");
    expect(img).toHaveAttribute("width", "24");
    expect(img).toHaveAttribute("height", "24");
    expect(screen.getByText("My IdP")).toBeInTheDocument();
  });

  test("does not leak the icon as an attribute of the button", () => {
    render(<SignInWithGeneric name="My IdP" icon={PNG_DATA_URI} />);
    expect(screen.getByRole("button")).not.toHaveAttribute("icon");
  });

  test.each([
    ["empty string", ""],
    ["undefined", undefined],
    ["javascript: URL", "javascript:alert(1)"],
    ["http: URL", "http://example.com/icon.png"],
    ["https: URL", "https://example.com/icon.png"],
    ["data:text/html", "data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg=="],
    ["non-base64 svg data URI", 'data:image/svg+xml;utf8,<svg xmlns="http://www.w3.org/2000/svg"/>'],
    ["data URI with trailing content", `${PNG_DATA_URI}" onerror="alert(1)`],
  ])("renders no img for %s", (_label, icon) => {
    const { container } = render(<SignInWithGeneric name="My IdP" icon={icon} />);

    expect(container.querySelector("img")).toBeNull();
    expect(screen.getByText("My IdP")).toBeInTheDocument();
  });
});
