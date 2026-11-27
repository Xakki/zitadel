import { UpdateVKIDProviderRequest, UpdateYandexProviderRequest } from 'src/app/proto/generated/zitadel/extidp/v1/extidp_pb';

import {
  buildUpdateVKIDRequest,
  buildUpdateYandexRequest,
  providerOptionsFromObject,
  ServiceTokenAction,
  VKIDProviderValues,
} from './ext-provider-requests';
import { STORED_OPTIONS } from './ext-provider.testing';

describe('requests of the native providers', () => {
  const options = () => providerOptionsFromObject(STORED_OPTIONS);

  const vkValues = (serviceTokenAction: ServiceTokenAction, serviceToken: string): VKIDProviderValues => ({
    name: 'VK',
    clientId: 'client',
    scopesList: ['email'],
    serviceTokenAction,
    serviceToken,
  });

  const vkUpdate = (action: ServiceTokenAction, token: string) =>
    UpdateVKIDProviderRequest.deserializeBinary(
      buildUpdateVKIDRequest('1', vkValues(action, token), options()).serializeBinary(),
    );

  it('copies every provider option', () => {
    expect(options().toObject()).toEqual(STORED_OPTIONS);
  });

  it('leaves the service token unset to keep it, whatever is left in the input', () => {
    expect(vkUpdate('keep', 'left over').hasServiceToken()).toBeFalse();
  });

  it('never turns a blank replacement into a removal', () => {
    expect(vkUpdate('replace', '').hasServiceToken()).toBeFalse();
    expect(vkUpdate('replace', '  ').hasServiceToken()).toBeFalse();
  });

  it('sends a replaced service token', () => {
    expect(vkUpdate('replace', ' token ').getServiceToken()).toBe('token');
  });

  it('removes the service token with a present, empty value', () => {
    const req = vkUpdate('remove', 'left over');

    expect(req.hasServiceToken()).toBeTrue();
    expect(req.getServiceToken()).toBe('');
  });

  it('sends the replaced values of a VK ID update', () => {
    const req = vkUpdate('keep', '');

    expect(req.getName()).toBe('VK');
    expect(req.getScopesList()).toEqual(['email']);
    expect(req.getProviderOptions()?.toObject()).toEqual(STORED_OPTIONS);
  });

  it('sends a Yandex ID client secret only if its update is requested', () => {
    const secretOf = (updateClientSecret: boolean, clientSecret: string) =>
      UpdateYandexProviderRequest.deserializeBinary(
        buildUpdateYandexRequest(
          '1',
          { name: 'Yandex', clientId: 'client', scopesList: ['login:email'], updateClientSecret, clientSecret },
          options(),
        ).serializeBinary(),
      ).getClientSecret();

    expect(secretOf(false, 'typed')).toBe('');
    expect(secretOf(true, '  ')).toBe('');
    expect(secretOf(true, ' new ')).toBe('new');
  });
});
