import { Injectable } from '@angular/core';

import { PolicyComponentServiceType } from '../modules/policies/policy-component-types.enum';
import {
  AddVKIDProviderRequest,
  AddVKIDProviderResponse,
  AddYandexProviderRequest,
  AddYandexProviderResponse,
  UpdateVKIDProviderRequest,
  UpdateVKIDProviderResponse,
  UpdateYandexProviderRequest,
  UpdateYandexProviderResponse,
} from '../proto/generated/zitadel/extidp/v1/extidp_pb';
import { GrpcService } from './grpc.service';

// RPCs of the native Yandex ID and VK ID providers. The admin API (instance) and the management API
// (organization) share the request and response messages.
@Injectable({
  providedIn: 'root',
})
export class ExtIdpService {
  constructor(private readonly grpcService: GrpcService) {}

  public addYandexProvider(
    serviceType: PolicyComponentServiceType,
    req: AddYandexProviderRequest,
  ): Promise<AddYandexProviderResponse.AsObject> {
    const call =
      serviceType === PolicyComponentServiceType.ADMIN
        ? this.grpcService.admin.addYandexProvider(req, null)
        : this.grpcService.mgmt.addYandexProvider(req, null);
    return call.then((resp) => resp.toObject());
  }

  public updateYandexProvider(
    serviceType: PolicyComponentServiceType,
    req: UpdateYandexProviderRequest,
  ): Promise<UpdateYandexProviderResponse.AsObject> {
    const call =
      serviceType === PolicyComponentServiceType.ADMIN
        ? this.grpcService.admin.updateYandexProvider(req, null)
        : this.grpcService.mgmt.updateYandexProvider(req, null);
    return call.then((resp) => resp.toObject());
  }

  public addVKIDProvider(
    serviceType: PolicyComponentServiceType,
    req: AddVKIDProviderRequest,
  ): Promise<AddVKIDProviderResponse.AsObject> {
    const call =
      serviceType === PolicyComponentServiceType.ADMIN
        ? this.grpcService.admin.addVKIDProvider(req, null)
        : this.grpcService.mgmt.addVKIDProvider(req, null);
    return call.then((resp) => resp.toObject());
  }

  public updateVKIDProvider(
    serviceType: PolicyComponentServiceType,
    req: UpdateVKIDProviderRequest,
  ): Promise<UpdateVKIDProviderResponse.AsObject> {
    const call =
      serviceType === PolicyComponentServiceType.ADMIN
        ? this.grpcService.admin.updateVKIDProvider(req, null)
        : this.grpcService.mgmt.updateVKIDProvider(req, null);
    return call.then((resp) => resp.toObject());
  }
}
