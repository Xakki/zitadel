import { Component, DestroyRef, inject } from '@angular/core';
import { takeUntilDestroyed } from '@angular/core/rxjs-interop';
import { AbstractControl, FormControl, FormGroup, ValidationErrors } from '@angular/forms';
import { Provider } from 'src/app/proto/generated/zitadel/idp_pb';

import { requiredValidator } from '../../form-field/validators/validators';
import { InfoSectionType } from '../../info-section/info-section.component';
import { ExtProviderFormDirective } from '../ext-provider/ext-provider-form.directive';
import {
  buildAddVKIDRequest,
  buildUpdateVKIDRequest,
  ServiceTokenAction,
  VKID_DEFAULT_SCOPES,
} from '../ext-provider/ext-provider-requests';

function notBlankValidator(control: AbstractControl): ValidationErrors | null {
  return requiredValidator(new FormControl(String(control.value ?? '').trim()));
}

@Component({
  selector: 'cnsl-provider-vkid',
  templateUrl: './provider-vkid.component.html',
  styleUrls: ['./provider-vkid.component.scss'],
  standalone: false,
})
export class ProviderVKIDComponent extends ExtProviderFormDirective {
  public readonly defaultScopes = VKID_DEFAULT_SCOPES.join(' ');
  protected readonly InfoSectionType = InfoSectionType;
  // the API only reports whether a token is stored, never the token itself
  public hasServiceToken: boolean = false;

  public readonly form = new FormGroup({
    name: new FormControl('', { nonNullable: true }),
    clientId: new FormControl('', { nonNullable: true, validators: [requiredValidator] }),
    serviceToken: new FormControl('', { nonNullable: true }),
    serviceTokenAction: new FormControl<ServiceTokenAction>('keep', { nonNullable: true }),
    scopesList: new FormControl<string[]>([...VKID_DEFAULT_SCOPES], { nonNullable: true }),
  });

  constructor() {
    super();
    const { serviceToken, serviceTokenAction } = this.form.controls;
    // asking for a new token requires one, in every other case the input is optional
    serviceTokenAction.valueChanges.pipe(takeUntilDestroyed(inject(DestroyRef))).subscribe((action) => {
      serviceToken.setValidators(action === 'replace' ? [notBlankValidator] : []);
      serviceToken.updateValueAndValidity();
    });
  }

  protected readProvider(provider: Provider.AsObject): boolean {
    const config = provider.config?.vkid;
    if (!config) {
      return false;
    }
    this.form.patchValue({ name: provider.name, clientId: config.clientId, scopesList: [...config.scopesList] });
    this.resetServiceToken(config.hasServiceToken);
    return true;
  }

  protected createProvider(): Promise<string> {
    const req = buildAddVKIDRequest(this.form.getRawValue(), this.options);
    return this.extIdp.addVKIDProvider(this.serviceType, req).then((resp) => {
      this.resetServiceToken(!!req.getServiceToken());
      return resp.id;
    });
  }

  protected updateProvider(id: string): Promise<unknown> {
    const req = buildUpdateVKIDRequest(id, this.form.getRawValue(), this.options);
    return this.extIdp.updateVKIDProvider(this.serviceType, req);
  }

  private resetServiceToken(stored: boolean): void {
    this.hasServiceToken = stored;
    this.form.controls.serviceTokenAction.setValue('keep');
    this.form.controls.serviceToken.setValue('');
  }
}
