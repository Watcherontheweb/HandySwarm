//go:build !windows

package main

func protectCloudKey(k []byte) ([]byte, error)   { return k, nil }
func unprotectCloudKey(k []byte) ([]byte, error) { return k, nil }
func cloudStorageDescription() string {
	return "Your API key is encrypted on this computer in HandySwarm's state folder, with a separate encryption key readable only by your user account."
}
