// Package cert puts a certificate of the administrator's choice in front of the
// MOS web page, and takes it away again without ever leaving nginx unable to start.
package cert

// Pair is a certificate chain (the server's own first) and its private key, both PEM.
type Pair struct {
	Chain []byte
	Key   []byte
}
