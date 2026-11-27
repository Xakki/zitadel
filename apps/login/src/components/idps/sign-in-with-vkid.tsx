"use client";

import { forwardRef, ReactNode } from "react";
import { SignInWithIdentityProviderProps } from "./base-button";
import { BrandIdpButton } from "./brand-idp-button";

/**
 * DROP-IN PLACE for the official VK ID logo. null means no official file has been supplied.
 *
 * Use only a file obtained from VK (VK ID for Business cabinet, brand page or support), keep it
 * unchanged and record its source and terms. Once set, it replaces the custom icon of the IdP.
 */
const VK_ID_OFFICIAL_LOGO: ReactNode = null;

export const SignInWithVKID = forwardRef<HTMLButtonElement, SignInWithIdentityProviderProps>(
  function SignInWithVKID(props, ref) {
    return <BrandIdpButton {...props} ref={ref} logo={VK_ID_OFFICIAL_LOGO} labelKey="signInWithVKID" />;
  },
);
