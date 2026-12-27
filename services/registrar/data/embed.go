// Package data embeds the register (register.yaml).
package data

import _ "embed"

// Register is the content of register.yaml.
//
//go:embed register.yaml
var Register []byte
