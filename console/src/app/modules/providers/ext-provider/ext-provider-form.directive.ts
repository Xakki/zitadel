import { COMMA, ENTER, SPACE } from '@angular/cdk/keycodes';
import { Location } from '@angular/common';
import { Directive, inject, Injector, OnInit, Type } from '@angular/core';
import { FormControl, FormGroup } from '@angular/forms';
import { MatChipInputEvent } from '@angular/material/chips';
import { ActivatedRoute } from '@angular/router';
import { BehaviorSubject, take } from 'rxjs';
import { GetProviderByIDRequest as AdminGetProviderByIDRequest } from 'src/app/proto/generated/zitadel/admin_pb';
import { Options, Provider } from 'src/app/proto/generated/zitadel/idp_pb';
import { GetProviderByIDRequest as MgmtGetProviderByIDRequest } from 'src/app/proto/generated/zitadel/management_pb';
import { AdminService } from 'src/app/services/admin.service';
import { Breadcrumb, BreadcrumbService, BreadcrumbType } from 'src/app/services/breadcrumb.service';
import { ExtIdpService } from 'src/app/services/ext-idp.service';
import { GrpcAuthService } from 'src/app/services/grpc-auth.service';
import { ManagementService } from 'src/app/services/mgmt.service';
import { ToastService } from 'src/app/services/toast.service';

import { PolicyComponentServiceType } from '../../policies/policy-component-types.enum';
import { ProviderNextService } from '../provider-next/provider-next.service';
import { defaultProviderOptions, providerOptionsFromObject } from './ext-provider-requests';

const DOCS_LINK = 'https://zitadel.com/docs/guides/integrate/identity-providers/additional-information';

// Shared behaviour of the create and edit forms of the native Yandex ID and VK ID providers.
// The update RPCs replace the stored values, so this form keeps the current name, scopes and options,
// whether or not the optional section was ever opened.
@Directive()
export abstract class ExtProviderFormDirective implements OnInit {
  private readonly authService = inject(GrpcAuthService);
  private readonly route = inject(ActivatedRoute);
  private readonly toast = inject(ToastService);
  private readonly injector = inject(Injector);
  private readonly location = inject(Location);
  private readonly breadcrumbService = inject(BreadcrumbService);
  private readonly nextSvc = inject(ProviderNextService);
  protected readonly extIdp = inject(ExtIdpService);

  public readonly separatorKeysCodes: number[] = [ENTER, COMMA, SPACE];

  public showOptional: boolean = false;
  // the options which are sent with the next request
  public options: Options = defaultProviderOptions();
  // snapshot for cnsl-provider-options: the component is recreated each time the optional section is opened
  // and has to show the current, possibly unsaved, options
  public initialOptions: Options.AsObject = this.options.toObject();

  public loading: boolean = false;
  public provider?: Provider.AsObject;
  // ID of the route, null on the create page
  public routeId: string | null = null;

  public justCreated$: BehaviorSubject<string> = new BehaviorSubject<string>('');
  public justActivated$ = new BehaviorSubject<boolean>(false);

  private readonly service$ = this.nextSvc.service(this.route.data);
  private readonly id$ = this.nextSvc.id(this.route.paramMap, this.justCreated$);
  public readonly exists$ = this.nextSvc.exists(this.id$);
  public readonly autofillLink$ = this.nextSvc.autofillLink(this.id$, DOCS_LINK);
  public readonly activateLink$ = this.nextSvc.activateLink(this.id$, this.justActivated$, DOCS_LINK, this.service$);
  public readonly expandWhatNow$ = this.nextSvc.expandWhatNow(this.id$, this.activateLink$, this.justCreated$);
  public readonly copyUrls$ = this.nextSvc.callbackUrls();

  protected serviceType: PolicyComponentServiceType = PolicyComponentServiceType.MGMT;
  private service!: ManagementService | AdminService;

  public abstract readonly form: FormGroup;

  // Fills the form from a stored provider. Returns false if the provider has another type.
  protected abstract readProvider(provider: Provider.AsObject): boolean;
  // Adds the provider and resolves with its ID.
  protected abstract createProvider(): Promise<string>;
  protected abstract updateProvider(id: string): Promise<unknown>;

  public ngOnInit(): void {
    this.route.data.pipe(take(1)).subscribe((data) => {
      this.serviceType = data['serviceType'];

      this.authService
        .isAllowed(this.serviceType === PolicyComponentServiceType.ADMIN ? ['iam.idp.write'] : ['org.idp.write'])
        .pipe(take(1))
        .subscribe((allowed) => (allowed ? this.form.enable() : this.form.disable()));

      switch (this.serviceType) {
        case PolicyComponentServiceType.MGMT:
          this.service = this.injector.get(ManagementService as Type<ManagementService>);

          const bread: Breadcrumb = {
            type: BreadcrumbType.ORG,
            routerLink: ['/org'],
          };

          this.breadcrumbService.setBreadcrumb([bread]);
          break;
        case PolicyComponentServiceType.ADMIN:
          this.service = this.injector.get(AdminService as Type<AdminService>);

          const iamBread = new Breadcrumb({
            type: BreadcrumbType.ORG,
            name: 'Instance',
            routerLink: ['/instance'],
          });
          this.breadcrumbService.setBreadcrumb([iamBread]);
          break;
      }

      this.routeId = this.route.snapshot.paramMap.get('id');
      if (this.routeId) {
        this.getData(this.routeId);
      }
    });
  }

  // The ID of the stored provider, empty as long as it is not created.
  public get existingId(): string {
    return this.provider?.id || this.justCreated$.value;
  }

  public get canSubmit(): boolean {
    // never save over a provider which is not loaded: the defaults of the form would replace its values
    return this.form.valid && !this.loading && (!this.routeId || !!this.provider);
  }

  public get scopes(): string[] {
    return this.scopesControl.value;
  }

  private get scopesControl(): FormControl<string[]> {
    return this.form.get('scopesList') as FormControl<string[]>;
  }

  private getData(id: string): void {
    this.loading = true;
    const req =
      this.serviceType === PolicyComponentServiceType.ADMIN
        ? new AdminGetProviderByIDRequest()
        : new MgmtGetProviderByIDRequest();
    req.setId(id);
    this.service
      .getProviderByID(req)
      .then((resp) => {
        this.loading = false;
        const provider = resp.idp;
        if (!provider || !this.readProvider(provider)) {
          return;
        }
        if (provider.config?.options) {
          this.options = providerOptionsFromObject(provider.config.options);
          this.initialOptions = this.options.toObject();
        }
        this.provider = provider;
      })
      .catch((error) => {
        this.toast.showError(error);
        this.loading = false;
      });
  }

  public toggleOptional(): void {
    this.showOptional = !this.showOptional;
    if (this.showOptional) {
      this.initialOptions = this.options.toObject();
    }
  }

  public submitForm(): void {
    if (!this.canSubmit) {
      return;
    }
    const id = this.existingId;
    this.loading = true;

    if (id) {
      this.updateProvider(id)
        .then(() => {
          setTimeout(() => {
            this.loading = false;
            this.close();
          }, 2000);
        })
        .catch((error) => {
          this.toast.showError(error);
          this.loading = false;
        });
    } else {
      this.createProvider()
        .then((addedId) => {
          this.loading = false;
          this.justCreated$.next(addedId);
        })
        .catch((error) => {
          this.toast.showError(error);
          this.loading = false;
        });
    }
  }

  public activate(): void {
    this.nextSvc.activate(this.id$, this.justActivated$, this.service$);
  }

  public close(): void {
    this.location.back();
  }

  public addScope(event: MatChipInputEvent): void {
    this.appendScope(event.value);
    event.chipInput?.clear();
  }

  public addScopeFromInput(input: HTMLInputElement): void {
    this.appendScope(input.value);
    input.value = '';
  }

  public removeScope(scope: string): void {
    this.scopesControl.setValue(this.scopes.filter((existing) => existing !== scope));
  }

  private appendScope(raw: string): void {
    const scope = raw.trim();
    if (scope && !this.scopes.includes(scope)) {
      this.scopesControl.setValue([...this.scopes, scope]);
    }
  }
}
