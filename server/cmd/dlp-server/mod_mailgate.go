//go:build !no_mailgate

package main

// The DLP of the mail server: letters checked, refused and held on the answer of the server (EM-01 … EM-03).
import _ "universitydlp/internal/mailgate"
