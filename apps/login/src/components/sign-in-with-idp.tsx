"use client";

import { redirectToIdp } from "@/lib/actions/idp";
import { getSignInIdpSlug } from "@/lib/idp";
import { IdentityProvider } from "@zitadel/proto/zitadel/settings/v2/login_settings_pb";
import { ReactNode, useActionState } from "react";
import { Alert } from "./alert";
import { AutoSubmitForm } from "./auto-submit-form";
import { SignInWithIdentityProviderProps } from "./idps/base-button";
import { SignInWithApple } from "./idps/sign-in-with-apple";
import { SignInWithAzureAd } from "./idps/sign-in-with-azure-ad";
import { SignInWithGeneric } from "./idps/sign-in-with-generic";
import { SignInWithGithub } from "./idps/sign-in-with-github";
import { SignInWithGitlab } from "./idps/sign-in-with-gitlab";
import { SignInWithGoogle } from "./idps/sign-in-with-google";
import { SignInWithVKID } from "./idps/sign-in-with-vkid";
import { SignInWithYandex } from "./idps/sign-in-with-yandex";
import { SignInWithZitadel } from "./idps/sign-in-with-zitadel";
import { Translated } from "./translated";

const components: Record<
  NonNullable<ReturnType<typeof getSignInIdpSlug>>,
  (props: SignInWithIdentityProviderProps) => ReactNode
> = {
  apple: SignInWithApple,
  oauth: SignInWithGeneric,
  oidc: SignInWithGeneric,
  github: SignInWithGithub,
  github_es: SignInWithGithub,
  azure: SignInWithAzureAd,
  google: (props) => <SignInWithGoogle {...props} e2e="google" />,
  gitlab: SignInWithGitlab,
  gitlab_es: SignInWithGitlab,
  saml: SignInWithGeneric,
  ldap: SignInWithGeneric,
  jwt: SignInWithGeneric,
  zitadel: SignInWithZitadel,
  yandex: SignInWithYandex,
  vkid: SignInWithVKID,
};

export interface SignInWithIDPProps {
  children?: ReactNode;
  identityProviders: IdentityProvider[];
  requestId?: string;
  organization?: string;
  sessionId?: string;
  postErrorRedirectUrl?: string;
  /** Forwarded to the IdP as login_hint so the user does not have to type the identifier again. */
  loginHint?: string;
  showLabel?: boolean;
}

export function SignInWithIdp({
  identityProviders,
  requestId,
  organization,
  sessionId,
  postErrorRedirectUrl,
  loginHint,
  showLabel = true,
}: Readonly<SignInWithIDPProps>) {
  const [state, action, _isPending] = useActionState(redirectToIdp, {});

  const renderIDPButton = (idp: IdentityProvider, index: number) => {
    const { id, name, type } = idp;
    const slug = getSignInIdpSlug(type);
    if (!slug) {
      return null;
    }
    const Component = components[slug];
    return (
      <form action={action} className="flex" key={`idp-${index}`}>
        <input type="hidden" name="id" value={id} />
        <input type="hidden" name="provider" value={slug} />
        <input type="hidden" name="requestId" value={requestId} />
        <input type="hidden" name="organization" value={organization} />
        {sessionId && <input type="hidden" name="sessionId" value={sessionId} />}
        {postErrorRedirectUrl && <input type="hidden" name="postErrorRedirectUrl" value={postErrorRedirectUrl} />}
        {loginHint && <input type="hidden" name="loginHint" value={loginHint} />}
        <Component key={id} name={name} icon={idp.icon} />
      </form>
    );
  };

  return (
    <div className="flex w-full flex-col space-y-2 text-sm">
      {state?.samlData && <AutoSubmitForm url={state.samlData.url} fields={state.samlData.fields} />}
      {showLabel && (
        <p className="ztdl-p text-center">
          <Translated i18nKey="orSignInWith" namespace="idp" />
        </p>
      )}
      {!!identityProviders?.length && identityProviders?.map(renderIDPButton)}
      {state?.error && (
        <div className="py-4">
          <Alert>{state?.error}</Alert>
        </div>
      )}
    </div>
  );
}

SignInWithIdp.displayName = "SignInWithIDP";
