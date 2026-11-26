import { FieldMappingValue } from '../provider-field-mapping/field-mapping';

// Client-side presets for the generic OAuth provider form.
// Applying a preset only fills the form; nothing is saved until the user saves.
export interface OAuthProviderPreset {
  key: string;
  // Display name of the provider; a product name, therefore not translated.
  name: string;
  // Suggested value for the ID attribute field.
  idAttribute: string;
  // Targets not listed here are cleared when the preset is applied.
  fieldMapping: Partial<FieldMappingValue>;
}

export const OAUTH_PROVIDER_PRESETS: OAuthProviderPreset[] = [
  {
    key: 'yandex',
    name: 'Yandex',
    idAttribute: 'id',
    fieldMapping: {
      email: ['default_email', 'emails.0'],
      given_name: ['first_name'],
      family_name: ['last_name'],
      display_name: ['display_name', 'real_name'],
      preferred_username: ['login'],
      // No avatar: Yandex returns only an avatar ID, not a URL.
    },
  },
  {
    key: 'vkid',
    name: 'VK ID',
    idAttribute: 'user.user_id',
    fieldMapping: {
      email: ['user.email'],
      given_name: ['user.first_name'],
      family_name: ['user.last_name'],
      avatar_url: ['user.avatar'],
    },
  },
];
