package zlynauth

// Secret holds a credential with redacted formatting and text encoding.
// Its zero value holds an empty string.
type Secret struct {
	// fmt can bypass methods inside private fields. It can print a function's
	// address, but it cannot format the string captured by the function.
	reveal func() string
}

// NewSecret wraps the supplied credential.
func NewSecret(value string) Secret {
	if value == "" {
		return Secret{}
	}
	return Secret{reveal: func() string { return value }}
}

// IsZero reports whether the secret holds an empty value.
func (s Secret) IsZero() bool { return s.reveal == nil }

// Value returns the plaintext for an explicit protocol or storage operation.
func (s Secret) Value() string {
	if s.reveal == nil {
		return ""
	}
	return s.reveal()
}

// String returns a redacted diagnostic representation.
func (Secret) String() string { return "[REDACTED]" }

// GoString redacts Go-syntax diagnostic output.
func (s Secret) GoString() string { return s.String() }

// MarshalText redacts text and JSON encodings of the credential.
func (s Secret) MarshalText() ([]byte, error) { return []byte(s.String()), nil }
