package zlynauth

// SigningAlgorithm identifies an asymmetric JWS signing algorithm.
// The zero value is not an algorithm.
type SigningAlgorithm string

// Signing algorithms supported for issuer-signed tokens.
const (
	RS256   SigningAlgorithm = "RS256"
	RS384   SigningAlgorithm = "RS384"
	RS512   SigningAlgorithm = "RS512"
	ES256   SigningAlgorithm = "ES256"
	ES384   SigningAlgorithm = "ES384"
	ES512   SigningAlgorithm = "ES512"
	PS256   SigningAlgorithm = "PS256"
	PS384   SigningAlgorithm = "PS384"
	PS512   SigningAlgorithm = "PS512"
	Ed25519 SigningAlgorithm = "Ed25519"
)
