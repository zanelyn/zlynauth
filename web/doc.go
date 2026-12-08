// Package web provides OpenID Connect browser sign-in and logout for a confidential client.
// Use Client.Begin to prepare a browser-bound login and LoginRedirect.Redirect to send
// the browser to its provider. Client.Callback returns the verified identity, OP session
// ID, server-side application data and optional ID token hint.
// Client.PrepareLogout builds the provider logout request. Client.ParseLogoutReturn
// parses the registered return, and Client.VerifyBackChannelLogout authenticates
// an incoming back-channel notification. Applications own session admission,
// logout state correlation, replay receipts and session invalidation.
package web
