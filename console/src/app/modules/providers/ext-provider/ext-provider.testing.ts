// Test harness of the native Yandex ID and VK ID provider forms. Only imported by specs.
import { Location } from '@angular/common';
import { NO_ERRORS_SCHEMA, Type } from '@angular/core';
import { ComponentFixture, TestBed } from '@angular/core/testing';
import { FormsModule, ReactiveFormsModule } from '@angular/forms';
import { MatButtonModule } from '@angular/material/button';
import { MatCheckboxModule } from '@angular/material/checkbox';
import { MatChipsModule } from '@angular/material/chips';
import { MatIconModule } from '@angular/material/icon';
import { MatProgressSpinnerModule } from '@angular/material/progress-spinner';
import { MatRadioModule } from '@angular/material/radio';
import { MatSelectModule } from '@angular/material/select';
import { MatTooltipModule } from '@angular/material/tooltip';
import { By } from '@angular/platform-browser';
import { ActivatedRoute, convertToParamMap } from '@angular/router';
import { TranslateModule } from '@ngx-translate/core';
import { of } from 'rxjs';
import { AutoLinkingOption, Options, Provider, ProviderConfig } from 'src/app/proto/generated/zitadel/idp_pb';
import { AdminService } from 'src/app/services/admin.service';
import { BreadcrumbService } from 'src/app/services/breadcrumb.service';
import { EnvironmentService } from 'src/app/services/environment.service';
import { ExtIdpService } from 'src/app/services/ext-idp.service';
import { GrpcAuthService } from 'src/app/services/grpc-auth.service';
import { LoginPolicyService } from 'src/app/services/login-policy.service';
import { ManagementService } from 'src/app/services/mgmt.service';
import { ToastService } from 'src/app/services/toast.service';

import { PolicyComponentServiceType } from '../../policies/policy-component-types.enum';
import { ProviderOptionsComponent } from '../../provider-options/provider-options.component';
import { ExtProviderFormDirective } from './ext-provider-form.directive';

// Stored options which differ from the defaults of a new provider in every value, so a reset is visible.
export const STORED_OPTIONS: Options.AsObject = {
  isLinkingAllowed: false,
  isCreationAllowed: false,
  isAutoCreation: true,
  isAutoUpdate: true,
  autoLinking: AutoLinkingOption.AUTO_LINKING_OPTION_EMAIL,
  assumeEmailVerified: true,
};

export const NEW_PROVIDER_OPTIONS: Options.AsObject = {
  isLinkingAllowed: true,
  isCreationAllowed: true,
  isAutoCreation: false,
  isAutoUpdate: false,
  autoLinking: AutoLinkingOption.AUTO_LINKING_OPTION_UNSPECIFIED,
  assumeEmailVerified: false,
};

// Builds a provider the way the API returns it: serialized to the wire format and converted back.
export function storedProvider(
  name: string,
  configure: (config: ProviderConfig) => void,
  options: Options.AsObject = STORED_OPTIONS,
): Provider.AsObject {
  const config = new ProviderConfig().setOptions(
    new Options()
      .setIsLinkingAllowed(options.isLinkingAllowed)
      .setIsCreationAllowed(options.isCreationAllowed)
      .setIsAutoCreation(options.isAutoCreation)
      .setIsAutoUpdate(options.isAutoUpdate)
      .setAutoLinking(options.autoLinking)
      .setAssumeEmailVerified(options.assumeEmailVerified),
  );
  configure(config);
  const provider = new Provider().setId('idp-1').setName(name).setConfig(config);
  return Provider.deserializeBinary(provider.serializeBinary()).toObject();
}

export interface HarnessSettings {
  serviceType?: PolicyComponentServiceType;
  // set on the edit page
  provider?: Provider.AsObject;
  loadError?: unknown;
  allowed?: boolean;
}

export async function createExtProviderHarness<T extends ExtProviderFormDirective>(
  component: Type<T>,
  settings: HarnessSettings = {},
) {
  const serviceType = settings.serviceType ?? PolicyComponentServiceType.ADMIN;
  const editing = !!settings.provider || !!settings.loadError;
  const params = convertToParamMap(editing ? { id: 'idp-1' } : {});

  const apiMock = () => ({
    getProviderByID: jasmine
      .createSpy('getProviderByID')
      .and.callFake(() =>
        settings.loadError ? Promise.reject(settings.loadError) : Promise.resolve({ idp: settings.provider }),
      ),
    getLoginPolicy: jasmine.createSpy('getLoginPolicy').and.resolveTo({ policy: { idpsList: [] } }),
  });
  const admin = apiMock();
  const mgmt = apiMock();

  const extIdp = jasmine.createSpyObj<ExtIdpService>('ExtIdpService', [
    'addYandexProvider',
    'updateYandexProvider',
    'addVKIDProvider',
    'updateVKIDProvider',
  ]);
  extIdp.addYandexProvider.and.resolveTo({ id: 'idp-new' });
  extIdp.updateYandexProvider.and.resolveTo({});
  extIdp.addVKIDProvider.and.resolveTo({ id: 'idp-new' });
  extIdp.updateVKIDProvider.and.resolveTo({});

  const toast = jasmine.createSpyObj('ToastService', ['showError', 'showInfo']);

  await TestBed.configureTestingModule({
    declarations: [component, ProviderOptionsComponent],
    imports: [
      FormsModule,
      ReactiveFormsModule,
      TranslateModule.forRoot(),
      MatButtonModule,
      MatCheckboxModule,
      MatChipsModule,
      MatIconModule,
      MatProgressSpinnerModule,
      MatRadioModule,
      MatSelectModule,
      MatTooltipModule,
    ],
    providers: [
      {
        provide: ActivatedRoute,
        useValue: { data: of({ serviceType }), paramMap: of(params), snapshot: { paramMap: params } },
      },
      { provide: AdminService, useValue: admin },
      { provide: ManagementService, useValue: mgmt },
      { provide: ExtIdpService, useValue: extIdp },
      { provide: ToastService, useValue: toast },
      { provide: GrpcAuthService, useValue: { isAllowed: () => of(settings.allowed ?? true) } },
      { provide: BreadcrumbService, useValue: { setBreadcrumb: () => {} } },
      { provide: Location, useValue: { back: () => {} } },
      { provide: EnvironmentService, useValue: { env: of({ issuer: 'https://issuer.example' }) } },
      { provide: LoginPolicyService, useValue: {} },
    ],
    schemas: [NO_ERRORS_SCHEMA],
  }).compileComponents();

  const fixture: ComponentFixture<T> = TestBed.createComponent(component);

  const settle = async () => {
    fixture.detectChanges();
    await new Promise((resolve) => setTimeout(resolve));
    fixture.detectChanges();
  };

  const query = <E extends Element = HTMLElement>(selector: string): E | null =>
    (fixture.nativeElement as HTMLElement).querySelector<E>(selector);

  // types into the input of a form control, as a user would
  const type = async (controlName: string, value: string) => {
    const input = query<HTMLInputElement>(`input[formcontrolname="${controlName}"]`);
    if (!input) {
      throw new Error(`input ${controlName} is not rendered`);
    }
    input.value = value;
    input.dispatchEvent(new Event('input'));
    await settle();
  };

  const click = async (selector: string) => {
    const element = query<HTMLElement>(selector);
    if (!element) {
      throw new Error(`${selector} is not rendered`);
    }
    element.click();
    await settle();
  };

  const submitButton = () => query<HTMLButtonElement>('button.continue-button')!;

  await settle();

  return {
    fixture,
    component: fixture.componentInstance,
    admin,
    mgmt,
    extIdp,
    toast,
    settle,
    query,
    type,
    click,
    submitButton,
    submit: async () => click('button.continue-button'),
    toggleOptional: async () => click('button.optional-toggle'),
    clickCheckbox: async (controlName: string) => click(`mat-checkbox[formcontrolname="${controlName}"] input`),
    hasElement: (selector: string) => !!fixture.debugElement.query(By.css(selector)),
    text: () => (fixture.nativeElement as HTMLElement).textContent ?? '',
  };
}
