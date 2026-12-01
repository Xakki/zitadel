import "server-only";
import { mergeMessages } from "./merge-messages";

export function mergeLoginMessages(
  fallbackMessages: Record<string, unknown> & { idp: { signInWithYandex: string } },
  localeMessages: Record<string, unknown> & { idp?: { signInWithYandex?: unknown } },
  customMessages: Record<string, unknown>,
) {
  const localeLabel = localeMessages.idp?.signInWithYandex;
  const signInWithYandex =
    typeof localeLabel === "string" && localeLabel.trim() ? localeLabel : fallbackMessages.idp.signInWithYandex;

  // The native button uses the built-in brand label, not the hosted sign-in phrase.
  return mergeMessages(fallbackMessages, localeMessages, customMessages, { idp: { signInWithYandex } });
}