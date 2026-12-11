// Package data embeds the definition of the lists (lists.yaml) and the public
// certificates it points to.
package data

import "embed"

// FS holds lists.yaml and certs/*.pem.
//
//go:embed lists.yaml certs/*.pem
var FS embed.FS

// ListsFile is the name of the definition file inside FS.
const ListsFile = "lists.yaml"
