import { AbstractControl, ValidationErrors } from '@angular/forms';
import { OAuthFieldMapping } from 'src/app/proto/generated/zitadel/idp_pb';

// Targets of the generic OAuth field mapping, in display order.
// The keys match the field names of zitadel.idp.v1.OAuthFieldMapping.
export const FIELD_MAPPING_TARGETS = [
  'email',
  'email_verified',
  'given_name',
  'family_name',
  'display_name',
  'nickname',
  'preferred_username',
  'phone',
  'avatar_url',
  'preferred_language',
] as const;

export type FieldMappingTarget = (typeof FIELD_MAPPING_TARGETS)[number];

// Ordered list of JSON paths (e.g. `user.email`, `emails.0`) per target.
export type FieldMappingValue = Record<FieldMappingTarget, string[]>;

export const MAX_PATHS_PER_TARGET = 5;
export const MAX_PATH_LENGTH = 200;

export function emptyFieldMapping(): FieldMappingValue {
  return FIELD_MAPPING_TARGETS.reduce((acc, target) => {
    acc[target] = [];
    return acc;
  }, {} as FieldMappingValue);
}

export function cloneFieldMapping(value?: Partial<FieldMappingValue> | null): FieldMappingValue {
  const clone = emptyFieldMapping();
  FIELD_MAPPING_TARGETS.forEach((target) => {
    clone[target] = [...(value?.[target] ?? [])];
  });
  return clone;
}

export function fieldMappingFromProto(mapping?: OAuthFieldMapping.AsObject | null): FieldMappingValue {
  return {
    email: [...(mapping?.emailList ?? [])],
    email_verified: [...(mapping?.emailVerifiedList ?? [])],
    given_name: [...(mapping?.givenNameList ?? [])],
    family_name: [...(mapping?.familyNameList ?? [])],
    display_name: [...(mapping?.displayNameList ?? [])],
    nickname: [...(mapping?.nicknameList ?? [])],
    preferred_username: [...(mapping?.preferredUsernameList ?? [])],
    phone: [...(mapping?.phoneList ?? [])],
    avatar_url: [...(mapping?.avatarUrlList ?? [])],
    preferred_language: [...(mapping?.preferredLanguageList ?? [])],
  };
}

// email_verified must describe the same value as the email path, so it requires a single email path.
export function hasEmailVerifiedConflict(value?: Partial<FieldMappingValue> | null): boolean {
  return cleanPaths(value?.email_verified).length > 0 && cleanPaths(value?.email).length > 1;
}

// Trims the paths and drops empty entries (e.g. a row added but never filled in).
function cleanPaths(paths?: string[]): string[] {
  return (paths ?? []).map((path) => path.trim()).filter((path) => path.length > 0);
}

export function fieldMappingToProto(value?: Partial<FieldMappingValue> | null): OAuthFieldMapping {
  return new OAuthFieldMapping()
    .setEmailList(cleanPaths(value?.email))
    .setEmailVerifiedList(cleanPaths(value?.email_verified))
    .setGivenNameList(cleanPaths(value?.given_name))
    .setFamilyNameList(cleanPaths(value?.family_name))
    .setDisplayNameList(cleanPaths(value?.display_name))
    .setNicknameList(cleanPaths(value?.nickname))
    .setPreferredUsernameList(cleanPaths(value?.preferred_username))
    .setPhoneList(cleanPaths(value?.phone))
    .setAvatarUrlList(cleanPaths(value?.avatar_url))
    .setPreferredLanguageList(cleanPaths(value?.preferred_language));
}

export function fieldMappingValidator(control: AbstractControl): ValidationErrors | null {
  const value = control.value as Partial<FieldMappingValue> | null;
  if (!value) {
    return null;
  }
  for (const target of FIELD_MAPPING_TARGETS) {
    const paths = cleanPaths(value[target]);
    if (paths.length > MAX_PATHS_PER_TARGET) {
      return { fieldMappingTooManyPaths: { target, max: MAX_PATHS_PER_TARGET } };
    }
    if (paths.some((path) => path.length > MAX_PATH_LENGTH)) {
      return { fieldMappingPathTooLong: { target, max: MAX_PATH_LENGTH } };
    }
  }
  if (hasEmailVerifiedConflict(value)) {
    return { fieldMappingEmailVerifiedMultipleEmails: true };
  }
  return null;
}
