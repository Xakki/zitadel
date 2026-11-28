import { firstValueFrom } from 'rxjs';

import { IDPOwnerType } from '../proto/generated/zitadel/idp_pb';
import { AdminService } from './admin.service';
import { GrpcService } from './grpc.service';
import { LoginPolicyService } from './login-policy.service';
import { ManagementService } from './mgmt.service';
import { StorageService } from './storage.service';

describe('LoginPolicyService', () => {
  const response = { details: undefined };

  const client = () => {
    const mock = jasmine.createSpyObj('client', ['addIDPToLoginPolicy']);
    mock.addIDPToLoginPolicy.and.resolveTo({ toObject: () => response });
    return mock;
  };

  const setup = () => {
    const grpc = { admin: client(), mgmt: client() };
    const grpcService = grpc as unknown as GrpcService;
    const storage = jasmine.createSpyObj<StorageService>('storage', ['getItem']);
    return {
      grpc,
      admin: new AdminService(grpcService, storage),
      mgmt: new ManagementService(grpcService),
    };
  };

  it('sends exactly one Admin request when activating an IdP', async () => {
    const { grpc, admin } = setup();

    const result = await firstValueFrom(new LoginPolicyService().activateIdp(admin, 'idp-id'));

    expect(result).toEqual(response);
    expect(grpc.admin.addIDPToLoginPolicy).toHaveBeenCalledTimes(1);
    expect(grpc.admin.addIDPToLoginPolicy.calls.mostRecent().args[0].getIdpId()).toBe('idp-id');
    expect(grpc.mgmt.addIDPToLoginPolicy).not.toHaveBeenCalled();
  });

  it('sends exactly one Management request for a valid owner', async () => {
    const { grpc, mgmt } = setup();

    const result = await firstValueFrom(
      new LoginPolicyService().activateIdp(mgmt, 'idp-id', IDPOwnerType.IDP_OWNER_TYPE_ORG),
    );

    expect(result).toEqual(response);
    expect(grpc.mgmt.addIDPToLoginPolicy).toHaveBeenCalledTimes(1);
    const request = grpc.mgmt.addIDPToLoginPolicy.calls.mostRecent().args[0];
    expect(request.getIdpId()).toBe('idp-id');
    expect(request.getOwnertype()).toBe(IDPOwnerType.IDP_OWNER_TYPE_ORG);
    expect(grpc.admin.addIDPToLoginPolicy).not.toHaveBeenCalled();
  });

  it('sends no request when the Management owner is invalid', () => {
    const { grpc, mgmt } = setup();

    expect(() =>
      new LoginPolicyService().activateIdp(mgmt, 'idp-id', IDPOwnerType.IDP_OWNER_TYPE_UNSPECIFIED),
    ).toThrowError('Must specify owner for management service');
    expect(grpc.mgmt.addIDPToLoginPolicy).not.toHaveBeenCalled();
    expect(grpc.admin.addIDPToLoginPolicy).not.toHaveBeenCalled();
  });
});
