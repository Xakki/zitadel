package domain

// Fork identity provider types.
//
// The values are explicit and start at 200 to stay clear of the upstream iota sequence of [IDPType].
// They are persisted in events and projections, so they must never change.
// The proto enums of the APIs use the same numbers for these types.
const (
	IDPTypeYandex IDPType = 200
	IDPTypeVKID   IDPType = 201
)

// IsExtIDPType reports whether t is a fork identity provider type.
func IsExtIDPType(t IDPType) bool {
	switch t {
	case IDPTypeYandex, IDPTypeVKID:
		return true
	default:
		return false
	}
}

// extCSSClass returns the CSS class of the login button of a fork identity provider type.
func extCSSClass(t IDPType) string {
	switch t {
	case IDPTypeYandex:
		return "yandex"
	case IDPTypeVKID:
		return "vkid"
	default:
		return ""
	}
}

// extDisplayName returns the default display name of a fork identity provider type.
func extDisplayName(t IDPType) string {
	switch t {
	case IDPTypeYandex:
		return "Yandex"
	case IDPTypeVKID:
		return "VK ID"
	default:
		return ""
	}
}
