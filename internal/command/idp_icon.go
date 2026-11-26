package command

import (
	"errors"
	"strings"

	"github.com/zitadel/zitadel/internal/domain"
	"github.com/zitadel/zitadel/internal/repository/idp"
	"github.com/zitadel/zitadel/internal/zerrors"
)

var errOAuthFieldMappingEmailVerified = errors.New("email_verified can only be mapped together with exactly one email path")

const (
	oauthFieldMappingMaxPaths   = 5
	oauthFieldMappingMaxPathLen = 200
)

// normalizeIDPIcon normalizes the icon of an added identity provider; nil and empty mean no icon.
func normalizeIDPIcon(icon *string) (string, error) {
	if icon == nil {
		return "", nil
	}
	normalized, err := domain.NormalizeIDPIcon(*icon)
	if err != nil {
		if errors.Is(err, domain.ErrIDPIconTooLarge) {
			return "", zerrors.ThrowInvalidArgument(err, "COMMA-Icon1", "Errors.Invalid.Argument")
		}
		return "", zerrors.ThrowInvalidArgument(err, "COMMA-Icon2", "Errors.Invalid.Argument")
	}
	return normalized, nil
}

// normalizeIDPIconChange normalizes the icon of a changed identity provider;
// nil keeps the current icon, an empty string removes it.
func normalizeIDPIconChange(icon *string) (*string, error) {
	if icon == nil {
		return nil, nil
	}
	normalized, err := normalizeIDPIcon(icon)
	if err != nil {
		return nil, err
	}
	return &normalized, nil
}

// normalizeOAuthIconAndFieldMapping validates the icon and field mapping of an added OAuth provider.
// An empty mapping is returned as nil.
func normalizeOAuthIconAndFieldMapping(icon *string, mapping *idp.OAuthFieldMapping) (string, *idp.OAuthFieldMapping, error) {
	normalizedIcon, err := normalizeIDPIcon(icon)
	if err != nil {
		return "", nil, err
	}
	normalizedMapping, err := normalizeOAuthFieldMapping(mapping)
	if err != nil {
		return "", nil, err
	}
	if normalizedMapping.IsEmpty() {
		normalizedMapping = nil
	}
	return normalizedIcon, normalizedMapping, nil
}

// normalizeOAuthIconAndFieldMappingChanges validates the icon and field mapping of a changed OAuth provider.
// nil values keep the current state, an empty string or mapping removes it.
func normalizeOAuthIconAndFieldMappingChanges(icon *string, mapping *idp.OAuthFieldMapping) (*string, *idp.OAuthFieldMapping, error) {
	normalizedIcon, err := normalizeIDPIconChange(icon)
	if err != nil {
		return nil, nil, err
	}
	normalizedMapping, err := normalizeOAuthFieldMapping(mapping)
	if err != nil {
		return nil, nil, err
	}
	return normalizedIcon, normalizedMapping, nil
}

// normalizeOAuthFieldMapping trims all paths and checks the limits of the mapping.
func normalizeOAuthFieldMapping(mapping *idp.OAuthFieldMapping) (*idp.OAuthFieldMapping, error) {
	if mapping == nil {
		return nil, nil
	}
	normalized := new(idp.OAuthFieldMapping)
	for _, field := range []struct {
		from []string
		to   *[]string
	}{
		{mapping.Email, &normalized.Email},
		{mapping.EmailVerified, &normalized.EmailVerified},
		{mapping.GivenName, &normalized.GivenName},
		{mapping.FamilyName, &normalized.FamilyName},
		{mapping.DisplayName, &normalized.DisplayName},
		{mapping.Nickname, &normalized.Nickname},
		{mapping.PreferredUsername, &normalized.PreferredUsername},
		{mapping.Phone, &normalized.Phone},
		{mapping.AvatarURL, &normalized.AvatarURL},
		{mapping.PreferredLanguage, &normalized.PreferredLanguage},
	} {
		if len(field.from) > oauthFieldMappingMaxPaths {
			return nil, zerrors.ThrowInvalidArgument(nil, "COMMA-Map1", "Errors.Invalid.Argument")
		}
		if len(field.from) == 0 {
			continue
		}
		paths := make([]string, 0, len(field.from))
		for _, path := range field.from {
			path = strings.TrimSpace(path)
			if path == "" || len(path) > oauthFieldMappingMaxPathLen {
				return nil, zerrors.ThrowInvalidArgument(nil, "COMMA-Map2", "Errors.Invalid.Argument")
			}
			paths = append(paths, path)
		}
		*field.to = paths
	}
	// the verification flag must belong to the resolved email, which is only guaranteed with a single email path
	if len(normalized.EmailVerified) > 0 && len(normalized.Email) > 1 {
		return nil, zerrors.ThrowInvalidArgument(errOAuthFieldMappingEmailVerified, "COMMA-Map3", "Errors.Invalid.Argument")
	}
	return normalized, nil
}
