"use client";

import { forwardRef } from "react";
import { BaseButton, SignInWithIdentityProviderProps } from "./base-button";

// Only base64 raster/SVG data URIs are rendered. Anything else (remote URLs, javascript:, other
// data: media types such as text/html) is ignored, so a misconfigured icon can never load external
// content or script. SVG is safe here because it is rendered through <img>, which never executes
// scripts inside the image.
const SAFE_IDP_ICON = /^data:image\/(png|jpeg|gif|webp|svg\+xml);base64,[A-Za-z0-9+/=]+$/;

export function isSafeIdpIcon(icon: string | undefined): icon is string {
  return !!icon && SAFE_IDP_ICON.test(icon);
}

export const SignInWithGeneric = forwardRef<HTMLButtonElement, SignInWithIdentityProviderProps>(
  function SignInWithGeneric(props, ref) {
    const { children, name = "", icon, className = "h-[50px]", ...restProps } = props;
    return (
      <BaseButton {...restProps} ref={ref} className={className}>
        {children ? (
          children
        ) : (
          <>
            {isSafeIdpIcon(icon) && (
              <img src={icon} alt="" width={24} height={24} className="h-6 w-6 shrink-0 object-contain" />
            )}
            <span className="w-full text-center">{name}</span>
          </>
        )}
      </BaseButton>
    );
  },
);
