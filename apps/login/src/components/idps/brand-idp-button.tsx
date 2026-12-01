"use client";

import { forwardRef, ReactNode } from "react";
import { Translated } from "../translated";
import { BaseButton, SignInWithIdentityProviderProps } from "./base-button";

export type BrandIdpButtonProps = SignInWithIdentityProviderProps & {
  /** The official brand asset. */
  logo: ReactNode;
  /** Key of the button text in the "idp" namespace. */
  labelKey: string;
};

/**
 * Button of a provider whose button text is fixed by the brand, so the IdP name set by an admin is
 * not shown.
 */
export const BrandIdpButton = forwardRef<HTMLButtonElement, BrandIdpButtonProps>(function BrandIdpButton(props, ref) {
  const { children, name: _name, logo, labelKey, ...restProps } = props;

  return (
    <BaseButton {...restProps} ref={ref}>
      {children ? (
        children
      ) : (
        <>
          <div className="flex h-12 w-12 items-center justify-center">{logo}</div>
          <span className="ml-4">
            <Translated i18nKey={labelKey} namespace="idp" />
          </span>
        </>
      )}
    </BaseButton>
  );
});
