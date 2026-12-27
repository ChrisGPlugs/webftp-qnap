// SPDX-License-Identifier: GPL-2.0-or-later

package main

import "encoding/pem"

func pemBlock(kind string, b []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: b})
}
