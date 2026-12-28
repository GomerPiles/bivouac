//go:build darwin && arm64

package main

// The macOS packager overlays this constant with the SHA-256 of the companion
// static Linux ARM64 guest helper. Development builds leave it empty.
const bundledLinuxHelperSHA256 = ""
