// Package brand holds the product name in one place for every user-facing
// string the backend serves: page titles, passkey relying-party names and the
// self-signed certificate organisation.
//
// The product name is HandySwarm (chosen December 2026; SkeinWorks was the
// working name). To rename, change ProductName here and APP_NAME in
// frontend/src/lib/brand.ts; see docs/product-name.md.
package brand

import (
	"strconv"
	"strings"
)

// ProductName is the name shown to people.
const ProductName = "HandySwarm"

// rpNameLiteral is the passkey relying-party name as the embedded browser
// scripts spell it.
const rpNameLiteral = `name: "SkeinWorks"`

// Script returns an embedded browser script with the relying-party name
// replaced by the current product name, so the scripts never need editing for
// a rename.
func Script(js []byte) []byte {
	return []byte(strings.ReplaceAll(string(js), rpNameLiteral, "name: "+strconv.Quote(ProductName)))
}
