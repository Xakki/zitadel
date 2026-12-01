import { describe, expect, test } from "vitest";
import en from "../../../locales/en.json";
import ru from "../../../locales/ru.json";
import { mergeLoginMessages } from "./merge-login-messages";

const hosted = { idp: { signInWithYandex: "Войти с Яндекс ID", signInWithGoogle: "Corporate Google" } };

describe("mergeLoginMessages", () => {
  test("keeps the built-in Yandex brand and applies other hosted labels in the same namespace", () => {
    const messages = mergeLoginMessages(en, ru, hosted);

    expect(messages.idp).toMatchObject({
      signInWithYandex: "Яндекс ID",
      signInWithGoogle: "Corporate Google",
      signInWithVKID: "VK ID",
    });
  });

  test.each([undefined, null, {}, "   "])("uses the built-in fallback when the locale label is %j", (localeLabel) => {
    const messages = mergeLoginMessages(en, { idp: { signInWithYandex: localeLabel } }, hosted);

    expect(messages.idp).toMatchObject({ signInWithYandex: "Yandex ID", signInWithGoogle: "Corporate Google" });
  });
});