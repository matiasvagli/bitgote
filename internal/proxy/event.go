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
	EventImport    EventKind = "import"    // Ref was read from the provider at Host; Reason is new, kept, short or unreadable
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
//
// Record has no error: a recorder that fails goes unhealthy and stays so.
// Healthy is how the proxy finds out, and it is what keeps a value from
// leaving without a trace: stopping the listener is asynchronous and doesn't
// reach the connections already open, so the request being served when the
// log fails would still go out. Before a request carries a secret, and again
// after the event that says so is recorded, the proxy asks Healthy and
// refuses to send if it is false.
type recorder interface {
	Record(Event)
	Healthy() bool
}
