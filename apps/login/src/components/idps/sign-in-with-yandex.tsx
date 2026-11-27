"use client";

import { forwardRef, ReactNode } from "react";
import { SignInWithIdentityProviderProps } from "./base-button";
import { BrandIdpButton } from "./brand-idp-button";

/**
 * DROP-IN PLACE for the official Yandex ID logo. null means no official file has been supplied.
 *
 * Use only a file downloaded from https://yandex.ru/dev/id/doc/ru/codes/buttons-design and keep it
 * unchanged (colors, strokes, icon and spacing). Once set, it replaces the custom icon of the IdP.
 * The button text "signInWithYandex" is prescribed by Yandex: if the chosen asset is a complete
 * button that already contains the text, the label of this button has to be removed as well.
 */
const YANDEX_ID_OFFICIAL_LOGO: ReactNode = null;

export const SignInWithYandex = forwardRef<HTMLButtonElement, SignInWithIdentityProviderProps>(
  function SignInWithYandex(props, ref) {
    return <BrandIdpButton {...props} ref={ref} logo={YANDEX_ID_OFFICIAL_LOGO} labelKey="signInWithYandex" />;
  },
);
