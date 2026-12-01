import "server-only";

import type { SessionProvider } from "@/lib/session-provider";
import { type IDP, IDPType } from "@zitadel/proto/zitadel/idp/v2/idp_pb";

export function describeSessionProvider(idp?: Pick<IDP, "type" | "name">): SessionProvider | undefined {
  switch (idp?.type) {
    case IDPType.IDP_TYPE_YANDEX:
      return "yandex";
    case IDPType.IDP_TYPE_VKID:
      return "vkid";
    case IDPType.IDP_TYPE_GOOGLE:
      return "google";
    default: {
      const name = idp?.name?.trim();
      // This metadata shares the browser's URL-encoded, size-limited sessions cookie.
      return name && encodeURIComponent(JSON.stringify(name)).length <= 144 ? { name } : undefined;
    }
  }
}