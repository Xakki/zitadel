import "server-only";

import { getValidLocaleFromLanguageTag } from "./auth-utils";

const MAX_IDP_LOCALE_ALLOWLIST_BYTES = 16 * 1024;

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function isConfigId(value: string): boolean {
  return !!value && value.length <= 256 && !/\s/.test(value);
}

export function getIdpLocaleAllowlist(): Map<string, Map<string, Set<string>>> | undefined {
  const raw = process.env.ZITADEL_LOGIN_IDP_LOCALE_ALLOWLIST;
  if (!raw || Buffer.byteLength(raw, "utf8") > MAX_IDP_LOCALE_ALLOWLIST_BYTES) {
    return;
  }

  let config: unknown;
  try {
    config = JSON.parse(raw);
  } catch {
    return;
  }
  if (!isRecord(config)) {
    return;
  }

  const clients = new Map<string, Map<string, Set<string>>>();
  for (const [clientId, entries] of Object.entries(config)) {
    if (!isConfigId(clientId) || !isRecord(entries)) {
      return;
    }
    const providers = new Map<string, Set<string>>();
    for (const [providerId, tags] of Object.entries(entries)) {
      if (!isConfigId(providerId) || !Array.isArray(tags)) {
        return;
      }
      const locales = new Set<string>();
      for (const tag of tags) {
        const locale = getValidLocaleFromLanguageTag(tag);
        if (!locale) {
          return;
        }
        locales.add(locale);
      }
      if (locales.size) {
        providers.set(providerId, locales);
      }
    }
    if (providers.size) {
      clients.set(clientId, providers);
    }
  }
  return clients.size ? clients : undefined;
}

/**
 * Checks if system user credentials are available for JWT authentication.
 *
 * System user authentication requires:
 * - AUDIENCE: The API audience for JWT authentication
 * - SYSTEM_USER_ID: The system user's ID
 * - SYSTEM_USER_PRIVATE_KEY: The private key for JWT signing
 * - SYSTEM_USER_PRIVATE_KEY_FILE: The private key file path for JWT signing
 *
 * Both multi-tenant and self-hosted deployments can use system user authentication.
 *
 * @returns true if system user credentials are present, false otherwise
 */
export function hasSystemUserCredentials(): boolean {
  return (
    !!process.env.AUDIENCE &&
    !!process.env.SYSTEM_USER_ID &&
    (!!process.env.SYSTEM_USER_PRIVATE_KEY || !!process.env.SYSTEM_USER_PRIVATE_KEY_FILE)
  );
}

/**
 * Checks if login client key file is available for JWT authentication.
 *
 * @returns true if ZITADEL_LOGINCLIENT_KEYFILE is present, false otherwise
 */
export function hasLoginClientKey(): boolean {
  return !!process.env.ZITADEL_LOGINCLIENT_KEYFILE;
}

/**
 * Checks if service account token is available for authentication.
 *
 * @returns true if ZITADEL_SERVICE_USER_TOKEN is present, false otherwise
 */
export function hasServiceUserToken(): boolean {
  return !!process.env.ZITADEL_SERVICE_USER_TOKEN;
}
