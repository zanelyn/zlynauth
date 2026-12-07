// Package web provides OpenID Connect browser sign-in and logout for Go applications.
// Create one Client with New, use Client.Begin to redirect the browser, and pass the
// registered callback to Client.Callback. CallbackResult contains the verified identity,
// optional OP session ID (SessionID), application-selected return destination, and optional
// RP-initiated logout hint. Use Client.PrepareLogout for RP-Initiated Logout and
// Client.VerifyLogoutToken for Back-Channel Logout 1.0 notifications. The application
// binds the issuer and subject to its local account and owns its sessions and replay state.
package web
