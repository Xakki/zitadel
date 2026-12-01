"use client";

import { forwardRef } from "react";
import { SignInWithIdentityProviderProps } from "./base-button";
import { BrandIdpButton } from "./brand-idp-button";

export const SignInWithYandex = forwardRef<HTMLButtonElement, SignInWithIdentityProviderProps>(
  function SignInWithYandex(props, ref) {
    const logo = (
      // eslint-disable-next-line @next/next/no-img-element -- Serve the official SVG unchanged.
      <img
        src={`${process.env.NEXT_PUBLIC_BASE_PATH ?? ""}/idp/yandex.svg`}
        alt=""
        width={24}
        height={24}
        className="h-6 w-6 shrink-0 object-contain"
      />
    );
    return <BrandIdpButton {...props} ref={ref} logo={logo} labelKey="signInWithYandex" />;
  },
);
