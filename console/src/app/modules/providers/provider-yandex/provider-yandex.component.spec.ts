import { PolicyComponentServiceType } from '../../policies/policy-component-types.enum';
import { YandexConfig } from '../../../proto/generated/zitadel/extidp/v1/config_pb';
import { AutoLinkingOption } from '../../../proto/generated/zitadel/idp_pb';
import {
  createExtProviderHarness,
  HarnessSettings,
  NEW_PROVIDER_OPTIONS,
  STORED_OPTIONS,
  storedProvider,
} from '../ext-provider/ext-provider.testing';
import { ProviderYandexComponent } from './provider-yandex.component';

const stored = () =>
  storedProvider('Work Yandex', (config) =>
    config.setYandex(new YandexConfig().setClientId('stored-client').setScopesList(['login:email', 'login:avatar'])),
  );

describe('ProviderYandexComponent', () => {
  const create = (settings?: HarnessSettings) => createExtProviderHarness(ProviderYandexComponent, settings);

  describe('create', () => {
    it('requires a client ID and a client secret', async () => {
      const h = await create();

      expect(h.submitButton().disabled).toBeTrue();
      await h.type('clientId', 'client');
      expect(h.submitButton().disabled).toBeTrue();
      await h.type('clientSecret', 'secret');
      expect(h.submitButton().disabled).toBeFalse();
    });

    it('sends name, default scopes and all options although the optional section was never opened', async () => {
      const h = await create();
      await h.type('clientId', 'client');
      await h.type('clientSecret', 'secret');
      await h.submit();

      expect(h.extIdp.addYandexProvider).toHaveBeenCalledTimes(1);
      const [serviceType, req] = h.extIdp.addYandexProvider.calls.mostRecent().args;
      expect(serviceType).toBe(PolicyComponentServiceType.ADMIN);
      expect(req.getName()).toBe('');
      expect(req.getClientId()).toBe('client');
      expect(req.getClientSecret()).toBe('secret');
      expect(req.getScopesList()).toEqual(['login:email', 'login:info']);
      expect(req.getProviderOptions()?.toObject()).toEqual(NEW_PROVIDER_OPTIONS);
    });

    it('updates the new provider afterwards and keeps its client secret', async () => {
      const h = await create();
      await h.type('clientId', 'client');
      await h.type('clientSecret', 'secret');
      await h.submit();

      expect(h.query('input[formcontrolname="clientSecret"]')).toBeNull();
      expect(h.component.form.controls.clientSecret.value).toBe('');
      await h.submit();

      expect(h.extIdp.addYandexProvider).toHaveBeenCalledTimes(1);
      const [, req] = h.extIdp.updateYandexProvider.calls.mostRecent().args;
      expect(req.getId()).toBe('idp-new');
      expect(req.getClientSecret()).toBe('');
      expect(req.getScopesList()).toEqual(['login:email', 'login:info']);
      expect(req.getProviderOptions()?.toObject()).toEqual(NEW_PROVIDER_OPTIONS);
    });
  });

  describe('edit', () => {
    it('sends all stored values although the optional section was never opened', async () => {
      const h = await create({ provider: stored() });
      await h.type('clientId', 'changed-client');
      await h.submit();

      const [, req] = h.extIdp.updateYandexProvider.calls.mostRecent().args;
      expect(req.getId()).toBe('idp-1');
      expect(req.getName()).toBe('Work Yandex');
      expect(req.getClientId()).toBe('changed-client');
      expect(req.getScopesList()).toEqual(['login:email', 'login:avatar']);
      expect(req.getProviderOptions()?.toObject()).toEqual(STORED_OPTIONS);
    });

    it('keeps the stored client secret unless a new one is entered', async () => {
      const h = await create({ provider: stored() });
      expect(h.query('input[formcontrolname="clientSecret"]')).toBeNull();
      expect(h.submitButton().disabled).toBeFalse();

      await h.submit();

      expect(h.extIdp.updateYandexProvider.calls.mostRecent().args[1].getClientSecret()).toBe('');
    });

    it('keeps the stored client secret if the update is requested with a blank input', async () => {
      const h = await create({ provider: stored() });
      await h.clickCheckbox('updateClientSecret');
      await h.type('clientSecret', '   ');
      await h.submit();

      expect(h.extIdp.updateYandexProvider.calls.mostRecent().args[1].getClientSecret()).toBe('');
    });

    it('sends a new client secret', async () => {
      const h = await create({ provider: stored() });
      await h.clickCheckbox('updateClientSecret');
      await h.type('clientSecret', 'new-secret');
      await h.submit();

      expect(h.extIdp.updateYandexProvider.calls.mostRecent().args[1].getClientSecret()).toBe('new-secret');
    });

    it('does not send a typed secret once the update checkbox is cleared again', async () => {
      const h = await create({ provider: stored() });
      await h.clickCheckbox('updateClientSecret');
      await h.type('clientSecret', 'typed');
      await h.clickCheckbox('updateClientSecret');
      await h.submit();

      expect(h.extIdp.updateYandexProvider.calls.mostRecent().args[1].getClientSecret()).toBe('');
    });

    it('keeps unsaved options when the optional section is closed and opened again', async () => {
      const h = await create({ provider: stored() });
      await h.toggleOptional();
      await h.clickCheckbox('isAutoUpdate');
      await h.toggleOptional();
      await h.toggleOptional();

      expect(h.query<HTMLInputElement>('mat-checkbox[formcontrolname="isAutoUpdate"] input')?.checked).toBeFalse();
      await h.submit();

      const [, req] = h.extIdp.updateYandexProvider.calls.mostRecent().args;
      expect(req.getProviderOptions()?.toObject()).toEqual({ ...STORED_OPTIONS, isAutoUpdate: false });
    });

    it('offers no email trust switch, but passes the stored value on', async () => {
      const h = await create({ provider: stored() });
      expect(h.text()).toContain('IDP.EXT.YANDEX.EMAILTRUST');
      await h.toggleOptional();

      expect(h.query('mat-checkbox[formcontrolname="isAutoCreation"]')).not.toBeNull();
      expect(h.query('mat-checkbox[formcontrolname="assumeEmailVerified"]')).toBeNull();
      await h.clickCheckbox('isAutoCreation');
      await h.submit();

      const options = h.extIdp.updateYandexProvider.calls.mostRecent().args[1].getProviderOptions()?.toObject();
      expect(options).toEqual({ ...STORED_OPTIONS, isAutoCreation: false });
    });

    it('sends the changed options and autolinking of the optional section', async () => {
      const h = await create({
        provider: storedProvider(
          'Yandex',
          (config) => config.setYandex(new YandexConfig().setClientId('c').setScopesList(['login:email'])),
          NEW_PROVIDER_OPTIONS,
        ),
      });
      await h.toggleOptional();
      await h.clickCheckbox('isLinkingAllowed');
      await h.submit();

      const options = h.extIdp.updateYandexProvider.calls.mostRecent().args[1].getProviderOptions()?.toObject();
      expect(options).toEqual({
        ...NEW_PROVIDER_OPTIONS,
        isLinkingAllowed: false,
        autoLinking: AutoLinkingOption.AUTO_LINKING_OPTION_UNSPECIFIED,
      });
    });

    it('adds and removes scopes without submitting the form', async () => {
      const h = await create({ provider: stored() });
      await h.toggleOptional();
      const input = h.query<HTMLInputElement>('.idp-scopes input')!;
      input.value = ' login:info ';
      await h.click('button.scope-add-button');

      expect(h.extIdp.updateYandexProvider).not.toHaveBeenCalled();
      expect(h.component.scopes).toEqual(['login:email', 'login:avatar', 'login:info']);
      h.component.removeScope('login:avatar');
      await h.submit();

      const [, req] = h.extIdp.updateYandexProvider.calls.mostRecent().args;
      expect(req.getScopesList()).toEqual(['login:email', 'login:info']);
    });

    it('never saves if the provider could not be loaded', async () => {
      const h = await create({ loadError: new Error('unavailable') });
      await h.type('clientId', 'client');
      await h.type('clientSecret', 'secret');

      expect(h.toast.showError).toHaveBeenCalled();
      expect(h.submitButton().disabled).toBeTrue();
      h.component.submitForm();
      expect(h.extIdp.updateYandexProvider).not.toHaveBeenCalled();
      expect(h.extIdp.addYandexProvider).not.toHaveBeenCalled();
    });

    it('never saves over a provider of another type', async () => {
      const h = await create({ provider: storedProvider('Other', () => {}) });
      await h.type('clientId', 'client');
      await h.type('clientSecret', 'secret');

      expect(h.submitButton().disabled).toBeTrue();
    });

    it('cannot be saved without the write permission', async () => {
      const h = await create({ provider: stored(), allowed: false });

      expect(h.submitButton().disabled).toBeTrue();
      h.component.submitForm();
      expect(h.extIdp.updateYandexProvider).not.toHaveBeenCalled();
    });

    it('uses the management API on organization level', async () => {
      const h = await create({ provider: stored(), serviceType: PolicyComponentServiceType.MGMT });
      await h.submit();

      expect(h.mgmt.getProviderByID).toHaveBeenCalled();
      expect(h.admin.getProviderByID).not.toHaveBeenCalled();
      expect(h.extIdp.updateYandexProvider.calls.mostRecent().args[0]).toBe(PolicyComponentServiceType.MGMT);
    });
  });
});
