import { Component } from '@angular/core';
import { FormControl, FormGroup } from '@angular/forms';
import { Provider } from 'src/app/proto/generated/zitadel/idp_pb';

import { requiredValidator } from '../../form-field/validators/validators';
import { ExtProviderFormDirective } from '../ext-provider/ext-provider-form.directive';
import {
  buildAddYandexRequest,
  buildUpdateYandexRequest,
  YANDEX_DEFAULT_SCOPES,
} from '../ext-provider/ext-provider-requests';

@Component({
  selector: 'cnsl-provider-yandex',
  templateUrl: './provider-yandex.component.html',
  standalone: false,
})
export class ProviderYandexComponent extends ExtProviderFormDirective {
  public readonly defaultScopes = YANDEX_DEFAULT_SCOPES.join(' ');

  public readonly form = new FormGroup({
    name: new FormControl('', { nonNullable: true }),
    clientId: new FormControl('', { nonNullable: true, validators: [requiredValidator] }),
    clientSecret: new FormControl('', { nonNullable: true, validators: [requiredValidator] }),
    updateClientSecret: new FormControl(false, { nonNullable: true }),
    scopesList: new FormControl<string[]>([...YANDEX_DEFAULT_SCOPES], { nonNullable: true }),
  });

  protected readProvider(provider: Provider.AsObject): boolean {
    const config = provider.config?.yandex;
    if (!config) {
      return false;
    }
    this.form.patchValue({ name: provider.name, clientId: config.clientId, scopesList: [...config.scopesList] });
    this.markClientSecretStored();
    return true;
  }

  protected createProvider(): Promise<string> {
    const req = buildAddYandexRequest(this.form.getRawValue(), this.options);
    return this.extIdp.addYandexProvider(this.serviceType, req).then((resp) => {
      this.markClientSecretStored();
      return resp.id;
    });
  }

  protected updateProvider(id: string): Promise<unknown> {
    const req = buildUpdateYandexRequest(id, this.form.getRawValue(), this.options);
    return this.extIdp.updateYandexProvider(this.serviceType, req);
  }

  // the secret is never returned and only sent again if the admin asks to change it
  private markClientSecretStored(): void {
    const { clientSecret, updateClientSecret } = this.form.controls;
    updateClientSecret.setValue(false);
    clientSecret.clearValidators();
    clientSecret.setValue('');
  }
}
