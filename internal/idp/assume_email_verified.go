package idp

// AssumeEmailVerified wraps the user so that [User.IsEmailVerified] reports true
// whenever the user has a non-empty email.
// It is used for identity providers which are trusted to only return verified emails.
func AssumeEmailVerified(user User) User {
	if user == nil {
		return nil
	}
	if _, ok := user.(assumedEmailVerifiedUser); ok {
		return user
	}
	return assumedEmailVerifiedUser{User: user}
}

type assumedEmailVerifiedUser struct {
	User
}

// IsEmailVerified is an implementation of the [User] interface.
func (u assumedEmailVerifiedUser) IsEmailVerified() bool {
	if u.GetEmail() != "" {
		return true
	}
	return u.User.IsEmailVerified()
}
