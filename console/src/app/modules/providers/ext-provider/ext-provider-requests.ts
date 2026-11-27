// Requests of the native Yandex ID and VK ID providers.
//
// The update RPCs REPLACE the stored values: an omitted name or scope list is reset to the default of the
// provider and omitted options become false. Every request therefore carries the name, the scopes and all
// options with their current values. The secrets are the only values which can be left out:
// - Yandex ID: a blank client secret keeps the stored one.
// - VK ID: an unset service token keeps the stored one, an empty string REMOVES it.
import {
  AddVKIDProviderRequest,
  AddYandexProviderRequest,
  UpdateVKIDProviderRequest,
  UpdateYandexProviderRequest,
} from 'src/app/proto/generated/zitadel/extidp/v1/extidp_pb';
import { AutoLinkingOption, Options } from 'src/app/proto/generated/zitadel/idp_pb';

// The scopes the API stores if none are sent. New providers are prefilled with them.
export const YANDEX_DEFAULT_SCOPES: readonly string[] = ['login:email', 'login:info'];
export const VKID_DEFAULT_SCOPES: readonly string[] = ['email'];

// What an update does with the stored VK ID service token. Removing it is always an explicit choice.
export type ServiceTokenAction = 'keep' | 'replace' | 'remove';

export interface ExtProviderValues {
  name: string;
  clientId: string;
  scopesList: string[];
}

export interface YandexProviderValues extends ExtProviderValues {
  clientSecret: string;
  updateClientSecret: boolean;
}

export interface VKIDProviderValues extends ExtProviderValues {
  serviceToken: string;
  serviceTokenAction: ServiceTokenAction;
}

// Options of a new provider. "Provider guarantees verified emails" is off.
export function defaultProviderOptions(): Options {
  return new Options()
    .setIsCreationAllowed(true)
    .setIsLinkingAllowed(true)
    .setIsAutoCreation(false)
    .setIsAutoUpdate(false)
    .setAutoLinking(AutoLinkingOption.AUTO_LINKING_OPTION_UNSPECIFIED)
    .setAssumeEmailVerified(false);
}

export function providerOptionsFromObject(options: Options.AsObject): Options {
  return new Options()
    .setIsCreationAllowed(options.isCreationAllowed)
    .setIsLinkingAllowed(options.isLinkingAllowed)
    .setIsAutoCreation(options.isAutoCreation)
    .setIsAutoUpdate(options.isAutoUpdate)
    .setAutoLinking(options.autoLinking)
    .setAssumeEmailVerified(options.assumeEmailVerified);
}

export function buildAddYandexRequest(values: YandexProviderValues, options: Options): AddYandexProviderRequest {
  return new AddYandexProviderRequest()
    .setName(values.name)
    .setClientId(values.clientId)
    .setClientSecret(values.clientSecret)
    .setScopesList([...values.scopesList])
    .setProviderOptions(options);
}

export function buildUpdateYandexRequest(
  id: string,
  values: YandexProviderValues,
  options: Options,
): UpdateYandexProviderRequest {
  const request = new UpdateYandexProviderRequest()
    .setId(id)
    .setName(values.name)
    .setClientId(values.clientId)
    .setScopesList([...values.scopesList])
    .setProviderOptions(options);
  if (values.updateClientSecret && values.clientSecret.trim()) {
    request.setClientSecret(values.clientSecret.trim());
  }
  return request;
}

export function buildAddVKIDRequest(values: VKIDProviderValues, options: Options): AddVKIDProviderRequest {
  return (
    new AddVKIDProviderRequest()
      .setName(values.name)
      .setClientId(values.clientId)
      // empty for a public application
      .setServiceToken(values.serviceToken.trim())
      .setScopesList([...values.scopesList])
      .setProviderOptions(options)
  );
}

export function buildUpdateVKIDRequest(id: string, values: VKIDProviderValues, options: Options): UpdateVKIDProviderRequest {
  const request = new UpdateVKIDProviderRequest()
    .setId(id)
    .setName(values.name)
    .setClientId(values.clientId)
    .setScopesList([...values.scopesList])
    .setProviderOptions(options);
  // setServiceToken marks the field as present, even for an empty string
  switch (values.serviceTokenAction) {
    case 'replace':
      // a blank input must never turn into a removal
      if (values.serviceToken.trim()) {
        request.setServiceToken(values.serviceToken.trim());
      }
      break;
    case 'remove':
      request.setServiceToken('');
      break;
  }
  return request;
}
