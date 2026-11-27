import { PolicyComponentServiceType } from '../modules/policies/policy-component-types.enum';
import {
  AddVKIDProviderRequest,
  AddYandexProviderRequest,
  UpdateVKIDProviderRequest,
  UpdateYandexProviderRequest,
} from '../proto/generated/zitadel/extidp/v1/extidp_pb';
import { ExtIdpService } from './ext-idp.service';
import { GrpcService } from './grpc.service';

describe('ExtIdpService', () => {
  const methods = ['addYandexProvider', 'updateYandexProvider', 'addVKIDProvider', 'updateVKIDProvider'];

  const client = () => {
    const mock = jasmine.createSpyObj('client', methods);
    methods.forEach((method) => mock[method].and.resolveTo({ toObject: () => ({}) }));
    return mock;
  };

  for (const [serviceType, used, unused] of [
    [PolicyComponentServiceType.ADMIN, 'admin', 'mgmt'],
    [PolicyComponentServiceType.MGMT, 'mgmt', 'admin'],
  ] as const) {
    it(`calls the ${used} API for ${serviceType} providers`, async () => {
      const grpc = { admin: client(), mgmt: client() };
      const service = new ExtIdpService(grpc as unknown as GrpcService);

      await service.addYandexProvider(serviceType, new AddYandexProviderRequest());
      await service.updateYandexProvider(serviceType, new UpdateYandexProviderRequest());
      await service.addVKIDProvider(serviceType, new AddVKIDProviderRequest());
      await service.updateVKIDProvider(serviceType, new UpdateVKIDProviderRequest());

      for (const method of methods) {
        expect(grpc[used][method]).toHaveBeenCalledTimes(1);
        expect(grpc[unused][method]).not.toHaveBeenCalled();
      }
    });
  }
});
