//go:build !devnode

package main

// signingSchemeFor is the signing hostname's scheme: the tailnet node serves HTTPS with its own certificate.
func signingSchemeFor(string) string { return "https" }
