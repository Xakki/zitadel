import type { Session } from "@zitadel/proto/zitadel/session/v2/session_pb";

export type SessionProvider = "yandex" | "vkid" | "google" | { name: string };

export function getSessionProvider(
  session: Pick<Session, "id" | "factors">,
  cookie?: { id: string; provider?: SessionProvider },
): SessionProvider | undefined {
  if (!cookie || cookie.id !== session.id || !session.factors?.intent?.verifiedAt) {
    return undefined;
  }
  return cookie.provider;
}