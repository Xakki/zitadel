// Fork: native Yandex ID and VK ID provider types.
import { IDPType } from "@zitadel/proto/zitadel/idp/v2/idp_pb";
import { IdentityProviderType } from "@zitadel/proto/zitadel/settings/v2/login_settings_pb";
import { readdirSync, readFileSync } from "fs";
import { resolve } from "path";
import { describe, expect, test } from "vitest";
import { idpTypeToIdentityProviderType, idpTypeToSlug } from "./idp";

describe("Yandex ID and VK ID types", () => {
  test("use the frozen fork enum values", () => {
    expect(IdentityProviderType.YANDEX).toBe(200);
    expect(IdentityProviderType.VKID).toBe(201);
    expect(IDPType.IDP_TYPE_YANDEX).toBe(200);
    expect(IDPType.IDP_TYPE_VKID).toBe(201);
  });

  test.each([
    [IdentityProviderType.YANDEX, "yandex"],
    [IdentityProviderType.VKID, "vkid"],
  ])("idpTypeToSlug maps %s to %s", (type, slug) => {
    expect(idpTypeToSlug(type)).toBe(slug);
  });

  // path of the single linked IdP in loginname, where only the v2 IDPType is known
  test.each([
    [IDPType.IDP_TYPE_YANDEX, IdentityProviderType.YANDEX, "yandex"],
    [IDPType.IDP_TYPE_VKID, IdentityProviderType.VKID, "vkid"],
  ])("idpTypeToIdentityProviderType maps %s to %s", (idpType, expected, slug) => {
    expect(idpTypeToIdentityProviderType(idpType)).toBe(expected);
    expect(idpTypeToSlug(idpTypeToIdentityProviderType(idpType))).toBe(slug);
  });

  // a type added to the API but not here makes the login throw as soon as such an IdP is active
  test("every type the API can send has a slug", () => {
    const types = Object.values(IdentityProviderType).filter(
      (value): value is IdentityProviderType => typeof value === "number" && value !== IdentityProviderType.UNSPECIFIED,
    );
    const slugs = types.map((type) => idpTypeToSlug(type));
    expect(new Set(slugs).size).toBe(types.length);
  });
});

describe("Yandex ID and VK ID button translations", () => {
  const localesDir = resolve(__dirname, "../../locales");
  const locales = readdirSync(localesDir).filter((file) => file.endsWith(".json"));
  const idpMessages = (file: string) => JSON.parse(readFileSync(resolve(localesDir, file), "utf-8")).idp;

  test.each(locales)("%s has both labels", (file) => {
    expect(idpMessages(file).signInWithYandex).toBe(file === "ru.json" ? "Войти с Яндекс ID" : "Sign in with Yandex ID");
    expect(idpMessages(file).signInWithVKID).toBe("VK ID");
  });
});
