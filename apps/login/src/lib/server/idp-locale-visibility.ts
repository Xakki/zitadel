import "server-only";

import { getSignInIdpSlug } from "@/lib/idp";
import type { IdentityProvider } from "@zitadel/proto/zitadel/settings/v2/login_settings_pb";
import { getValidLocaleFromLanguageTag } from "./auth-utils";
import { getIdpLocaleAllowlist } from "./deployment";
import { getAuthRequest, type WithServiceConfig } from "./zitadel";

export async function getVisibleIdentityProviders({
  identityProviders,
  requestId,
  serviceConfig,
}: WithServiceConfig<{
  identityProviders: IdentityProvider[];
  requestId?: string;
}>): Promise<IdentityProvider[]> {
  if (!identityProviders.length || typeof requestId !== "string" || !requestId.startsWith("oidc_")) {
    return identityProviders;
  }
  const authRequestId = requestId.slice("oidc_".length);
  if (!authRequestId || /\s/.test(authRequestId)) {
    return identityProviders;
  }
  const allowlist = getIdpLocaleAllowlist();
  if (!allowlist) {
    return identityProviders;
  }

  let response: Awaited<ReturnType<typeof getAuthRequest>>;
  try {
    response = await getAuthRequest({ serviceConfig, authRequestId });
  } catch {
    // An unavailable OIDC request must not remove existing login choices.
    return identityProviders;
  }
  const authRequest = response?.authRequest;
  if (authRequest?.id !== authRequestId || !Array.isArray(authRequest.uiLocales)) {
    return identityProviders;
  }
  const providers = allowlist.get(authRequest.clientId);
  if (!providers) {
    return identityProviders;
  }

  for (const tag of authRequest.uiLocales) {
    const locale = getValidLocaleFromLanguageTag(tag);
    if (!locale) {
      continue;
    }
    const visible = identityProviders.filter(({ id, type }) => {
      const locales = providers.get(id);
      return getSignInIdpSlug(type) !== undefined && (!locales || locales.has(locale));
    });
    return visible.length ? visible : identityProviders;
  }
  return identityProviders;
}
