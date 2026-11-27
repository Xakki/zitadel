import { VKIDConfig } from '../../../proto/generated/zitadel/extidp/v1/config_pb';
import { UpdateVKIDProviderRequest } from '../../../proto/generated/zitadel/extidp/v1/extidp_pb';
import { PolicyComponentServiceType } from '../../policies/policy-component-types.enum';
import {
  createExtProviderHarness,
  HarnessSettings,
  NEW_PROVIDER_OPTIONS,
  STORED_OPTIONS,
  storedProvider,
} from '../ext-provider/ext-provider.testing';
import { ProviderVKIDComponent } from './provider-vkid.component';

const stored = (hasServiceToken: boolean, options = STORED_OPTIONS) =>
  storedProvider(
    'Work VK',
    (config) =>
      config.setVkid(
        new VKIDConfig().setClientId('stored-client').setScopesList(['email', 'phone']).setHasServiceToken(hasServiceToken),
      ),
    options,
  );

// what the API receives: presence of the optional service token must survive the wire format
const onTheWire = (req: UpdateVKIDProviderRequest) => UpdateVKIDProviderRequest.deserializeBinary(req.serializeBinary());

const radio = (value: string) => `mat-radio-button input[value="${value}"]`;

describe('ProviderVKIDComponent', () => {
  const create = (settings?: HarnessSettings) => createExtProviderHarness(ProviderVKIDComponent, settings);

  async function update(h: Awaited<ReturnType<typeof create>>) {
    await h.submit();
    return onTheWire(h.extIdp.updateVKIDProvider.calls.mostRecent().args[1]);
  }

  describe('create', () => {
    it('creates a public application without a service token and with all defaults', async () => {
      const h = await create();
      expect(h.submitButton().disabled).toBeTrue();
      await h.type('clientId', 'client');
      await h.submit();

      const [serviceType, req] = h.extIdp.addVKIDProvider.calls.mostRecent().args;
      expect(serviceType).toBe(PolicyComponentServiceType.ADMIN);
      expect(req.getName()).toBe('');
      expect(req.getClientId()).toBe('client');
      expect(req.getServiceToken()).toBe('');
      expect(req.getScopesList()).toEqual(['email']);
      expect(req.getProviderOptions()?.toObject()).toEqual(NEW_PROVIDER_OPTIONS);
    });

    it('sends the service token of a confidential application and keeps it afterwards', async () => {
      const h = await create();
      await h.type('clientId', 'client');
      await h.type('serviceToken', ' token ');
      await h.submit();

      expect(h.extIdp.addVKIDProvider.calls.mostRecent().args[1].getServiceToken()).toBe('token');
      expect(h.component.hasServiceToken).toBeTrue();
      expect(h.component.form.controls.serviceToken.value).toBe('');
      expect(h.query('input[formcontrolname="serviceToken"]')).toBeNull();

      const req = await update(h);
      expect(req.getId()).toBe('idp-new');
      expect(req.hasServiceToken()).toBeFalse();
    });
  });

  describe('edit', () => {
    it('sends all stored values although the optional section was never opened', async () => {
      const h = await create({ provider: stored(true) });
      await h.type('clientId', 'changed-client');

      const req = await update(h);
      expect(req.getId()).toBe('idp-1');
      expect(req.getName()).toBe('Work VK');
      expect(req.getClientId()).toBe('changed-client');
      expect(req.getScopesList()).toEqual(['email', 'phone']);
      expect(req.getProviderOptions()?.toObject()).toEqual(STORED_OPTIONS);
    });

    for (const hasServiceToken of [true, false]) {
      it(`does not set the service token by default (stored: ${hasServiceToken})`, async () => {
        const h = await create({ provider: stored(hasServiceToken) });
        expect(h.query('input[formcontrolname="serviceToken"]')).toBeNull();

        expect((await update(h)).hasServiceToken()).toBeFalse();
      });
    }

    it('replaces the service token', async () => {
      const h = await create({ provider: stored(true) });
      await h.click(radio('replace'));
      await h.type('serviceToken', 'new-token');

      const req = await update(h);
      expect(req.hasServiceToken()).toBeTrue();
      expect(req.getServiceToken()).toBe('new-token');
    });

    it('requires a value to replace the service token, so a blank input never removes it', async () => {
      const h = await create({ provider: stored(true) });
      await h.click(radio('replace'));
      expect(h.submitButton().disabled).toBeTrue();
      await h.type('serviceToken', '   ');
      expect(h.submitButton().disabled).toBeTrue();

      await h.click(radio('keep'));
      expect(h.submitButton().disabled).toBeFalse();
      expect((await update(h)).hasServiceToken()).toBeFalse();
    });

    it('removes the service token only on the explicit choice, with a warning', async () => {
      const h = await create({ provider: stored(true) });
      expect(h.text()).not.toContain('IDP.EXT.VKID.SERVICETOKEN_REMOVE_WARNING');
      await h.click(radio('remove'));
      expect(h.text()).toContain('IDP.EXT.VKID.SERVICETOKEN_REMOVE_WARNING');

      const req = await update(h);
      expect(req.hasServiceToken()).toBeTrue();
      expect(req.getServiceToken()).toBe('');
    });

    it('keeps the service token if the removal is taken back', async () => {
      const h = await create({ provider: stored(true) });
      await h.click(radio('remove'));
      await h.click(radio('keep'));

      expect((await update(h)).hasServiceToken()).toBeFalse();
    });

    it('offers no removal without a stored service token', async () => {
      const h = await create({ provider: stored(false) });

      expect(h.query(radio('remove'))).toBeNull();
      expect(h.query(radio('replace'))).not.toBeNull();
      expect(h.text()).toContain('IDP.EXT.VKID.SERVICETOKEN_NOTSTORED');
    });

    it('shows the email trust as off by default and lets the admin enable it', async () => {
      const h = await create({ provider: stored(false, NEW_PROVIDER_OPTIONS) });
      expect(h.text()).toContain('IDP.EXT.VKID.EMAILTRUST_OFF');
      await h.toggleOptional();
      expect(h.text()).toContain('IDP.EXT.VKID.ASSUMEEMAILVERIFIED_DESC');
      const checkbox = 'mat-checkbox[formcontrolname="assumeEmailVerified"] input';
      expect(h.query<HTMLInputElement>(checkbox)?.checked).toBeFalse();

      await h.clickCheckbox('assumeEmailVerified');
      expect(h.text()).toContain('IDP.EXT.VKID.EMAILTRUST_ON');
      await h.toggleOptional();

      expect((await update(h)).getProviderOptions()?.getAssumeEmailVerified()).toBeTrue();
    });

    it('never saves if the provider could not be loaded', async () => {
      const h = await create({ loadError: new Error('unavailable') });
      await h.type('clientId', 'client');

      expect(h.submitButton().disabled).toBeTrue();
      h.component.submitForm();
      expect(h.extIdp.updateVKIDProvider).not.toHaveBeenCalled();
      expect(h.extIdp.addVKIDProvider).not.toHaveBeenCalled();
    });

    it('uses the management API on organization level', async () => {
      const h = await create({ provider: stored(true), serviceType: PolicyComponentServiceType.MGMT });
      await h.submit();

      expect(h.mgmt.getProviderByID).toHaveBeenCalled();
      expect(h.admin.getProviderByID).not.toHaveBeenCalled();
      expect(h.extIdp.updateVKIDProvider.calls.mostRecent().args[0]).toBe(PolicyComponentServiceType.MGMT);
    });
  });
});
