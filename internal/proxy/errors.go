package proxy

import "errors"

var (
	ErrUnclosedRef   = errors.New("secret reference without closing }}")
	ErrNoValue       = errors.New("no value for secret reference")
	ErrUnknownFormat = errors.New("unknown substitution format")
	ErrHeaderUnsafe  = errors.New("secret value has control characters and can't go in a header")
	ErrJSONPosition  = errors.New("secret reference must be inside a json string")
	ErrBodyFormat    = errors.New("body type can't carry secret references")
	ErrBlockedAddr   = errors.New("address is not public")
	ErrNoAddress     = errors.New("host has no address")

	ErrBadConfig       = errors.New("invalid proxy config")
	ErrProxyAuth       = errors.New("missing or wrong proxy token")
	ErrPlainHTTP       = errors.New("only https through connect is allowed")
	ErrHostNotApproved = errors.New("connection not approved")
	ErrNoClientHello   = errors.New("tunnel did not start with a tls client hello")
	ErrECH             = errors.New("encrypted client hello is not allowed")
	ErrSNIMismatch     = errors.New("tls server name does not match the connect host")
	ErrHandshake       = errors.New("tls handshake with the client failed")
	ErrClosed          = errors.New("proxy closed")

	ErrNotApproved   = errors.New("secret use not approved")
	ErrHostMismatch  = errors.New("request host does not match the connect host")
	ErrRequestTarget = errors.New("request target must be a path")
	ErrRefPlace      = errors.New("secret references only go in header values and the body")
	ErrUpgrade       = errors.New("protocol upgrades are not supported")
	ErrTooLarge      = errors.New("body larger than the proxy can check")
	ErrCompressed    = errors.New("upstream response is compressed")
	ErrUpstream      = errors.New("upstream request failed")
	ErrUpstreamSlow  = errors.New("upstream did not answer in time")
	ErrSlowBody      = errors.New("request body did not arrive in time")
	ErrAuditDown     = errors.New("audit log is not working, secrets are not sent")

	// ErrResponseTooLarge comes after the request reached the server: it
	// may have taken effect even though its answer is withheld.
	ErrResponseTooLarge = errors.New("upstream response larger than the proxy can check")

	ErrImportRequest    = errors.New("import is post /import/<name> with an empty body")
	ErrImportNotAllowed = errors.New("import not in the policy")
	ErrImportDenied     = errors.New("import not approved")
	ErrImportFailed     = errors.New("import failed")
)
