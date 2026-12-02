package application

// webSocketRoute makes a route of a fragment a WebSocket route (section 04). A handshake from any
// other origin than the application's finds no route. nginx relays the upgraded connection over the
// ordinary https upstream, and closes it when nothing passed in either direction for the idle
// timeout of the WebSocket traffic class.
func webSocketRoute(in Inputs, rendered Route) Route {
	class := in.Defaults.TrafficClasses.WebSocket
	rendered.Vars = append(rendered.Vars, []any{"http_origin", "==", "https://" + in.Installation.ApplicationHostname})
	rendered.EnableWebSocket = true
	idle := class.IdleTimeoutS.Duration()
	rendered.Timeout = timeouts(class.UpstreamTimeoutsMS.Connect.Duration(), idle, idle)
	return rendered
}
