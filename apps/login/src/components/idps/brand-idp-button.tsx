"use client";

import { forwardRef, ReactNode } from "react";
import { Translated } from "../translated";
import { BaseButton, SignInWithIdentityProviderProps } from "./base-button";
import { IdpIcon } from "./sign-in-with-generic";

export type BrandIdpButtonProps = SignInWithIdentityProviderProps & {
  /** The official brand asset, or null while none has been supplied. */
  logo: ReactNode;
  /** Key of the button text in the "idp" namespace. */
  labelKey: string;
};

/**
 * Button of a provider whose button text is fixed by the brand, so the IdP name set by an admin is
 * not shown. Without an official logo it is text only, apart from the custom icon of the IdP. Brand
 * logos are never drawn or approximated here.
 */
export const BrandIdpButton = forwardRef<HTMLButtonElement, BrandIdpButtonProps>(function BrandIdpButton(props, ref) {
  const { children, name: _name, icon, logo, labelKey, className = "h-[50px]", ...restProps } = props;

  return (
    <BaseButton {...restProps} ref={ref} className={className}>
      {children ? (
        children
      ) : (
        <>
          {logo ?? <IdpIcon icon={icon} />}
          <span className="w-full text-center">
            <Translated i18nKey={labelKey} namespace="idp" />
          </span>
        </>
      )}
    </BaseButton>
  );
});
