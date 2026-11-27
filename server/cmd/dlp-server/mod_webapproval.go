//go:build !no_webapproval

package main

// PL-04 for the channel «web»: a person asks for a file or a text a rule holds in the browser, the officer decides.
import _ "universitydlp/internal/webapproval"
