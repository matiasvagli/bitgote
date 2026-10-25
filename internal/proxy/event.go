package proxy

// EventKind says what the proxy did with a connection.
type EventKind string

const (
	EventDenied    EventKind = "denied"    // rejected; Reason says why
	EventTunnel    EventKind = "tunnel"    // bytes copied to Host without opening the TLS
	EventIntercept EventKind = "intercept" // TLS opened; each request is checked
	EventSecret    EventKind = "secret"    // Ref's value went to Host in a request
	EventRequest   EventKind = "request"   // a request went to Host and got Status
	EventApproval  EventKind = "approval"  // the human answered Reason about Host, or Ref on Host
)

// Event is what the proxy reports for the audit log. It names hosts,
// references and errors, never values or the proxy token. Method and Path
// come from the agent, but the policy already checked them: the method is a
// token and the path is printable ASCII, without the query.
type Event struct {
	Kind   EventKind
	Host   string // the host normalized by the policy, or "" if invalid
	Reason string
	Method string
	Path   string
	Ref    string
	Status int
}

// recorder receives the proxy's events. Record is called from many
// connections at once.
type recorder interface {
	Record(Event)
}
