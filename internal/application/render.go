package application

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
)

// Source reads the renderer's inputs.
type Source interface {
	Read(Request) (Inputs, error)
}

// Sink writes the rendered files into the output directory, each beside the current one and
// renamed into place.
type Sink interface {
	Write(dir string, out Output) error
}

// Renderer is the use case behind the render command.
type Renderer struct {
	Source Source
	Trial  Trial
	Sink   Sink
}

// Render reads the inputs, renders and checks them, loads the rendered files into a trial instance
// of the image that the request names, and writes them only when that instance loaded every
// rendered route and upstream. A failure at any step writes nothing, so the current files stay in
// place and a running Edge keeps serving them.
func (r Renderer) Render(req Request) error {
	in, err := r.Source.Read(req)
	if err != nil {
		return err
	}
	out, err := render(in)
	if err != nil {
		return err
	}
	if err := trialLoad(r.Trial, req.Image, in, out); err != nil {
		return err
	}
	return r.Sink.Write(req.Out, out)
}

// Output is the rendered configuration: one apisix.yaml for each Edge instance and one config.yaml
// for the installation.
type Output struct {
	Instances []InstanceOutput
	Config    ConfigFile
}

// InstanceOutput is the apisix.yaml of the Edge instance at Address.
type InstanceOutput struct {
	Address string
	File    ApisixFile
}

// render checks and renders the inputs. The same inputs always give the same output.
func render(in Inputs) (Output, error) {
	if err := check(in); err != nil {
		return Output{}, err
	}
	file, err := renderApisix(in)
	if err != nil {
		return Output{}, err
	}
	if err := checkRendered(file, in.Defaults.Listeners); err != nil {
		return Output{}, err
	}
	out := Output{Config: renderConfig(in)}
	for _, edge := range in.Instances[EdgeSlug] {
		out.Instances = append(out.Instances, InstanceOutput{Address: edge.Address, File: file})
	}
	return out, nil
}

func renderApisix(in Inputs) (ApisixFile, error) {
	file := ApisixFile{
		Routes:    []Route{},
		Upstreams: []Upstream{},
		SSLs: []SSL{{
			// Each public hostname has its own certificate (section 03).
			ID:   "application-hostname",
			SNIs: []string{in.Installation.ApplicationHostname},
			Cert: in.Secrets.ApplicationCertificate,
			Key:  in.Secrets.ApplicationKey,
		}, {
			ID:   "authentication-hostname",
			SNIs: []string{in.Installation.AuthenticationHostname},
			Cert: in.Secrets.AuthenticationCertificate,
			Key:  in.Secrets.AuthenticationKey,
		}, {
			// Edge's own certificate carries the name edge and serves the internal listener (section 07).
			ID:   string(EdgeSlug),
			SNIs: []string{string(EdgeSlug)},
			Cert: in.Secrets.EdgeCertificate,
			Key:  in.Secrets.EdgeKey,
		}},
		// One global rule carries the local flood limits of the external listener (section 05), and one
		// traces, counts and identifies every request (section 09).
		GlobalRules:    []GlobalRule{floodRule(in), telemetryRule()},
		PluginMetadata: []any{telemetryMetadata(in)},
	}
	for _, fragment := range in.Fragments {
		if len(in.Instances[fragment.Slug]) == 0 {
			return ApisixFile{}, &Refusal{Fragment: fragment.Slug, Rule: "the instances file lists no instance of this deployable"}
		}
		for _, route := range fragment.Routes {
			for _, methods := range route.methodGroups() {
				file.Routes = append(file.Routes, externalRoute(in, fragment.Slug, route, methods))
			}
		}
	}
	// Every deployable has one upstream, which its external routes and its internal route share,
	// whether it ships a fragment or not (section 07).
	deployed := deployables(in.Instances)
	for _, slug := range deployed {
		file.Upstreams = append(file.Upstreams, deployableUpstream(in, slug, in.Instances[slug]))
	}
	if keycloak := in.Instances[KeycloakSlug]; len(keycloak) > 0 {
		file.Routes = append(file.Routes, keycloakRoutes(in)...)
		file.Upstreams = append(file.Upstreams, upstream(KeycloakSlug, keycloak))
	}
	if identity := in.Instances[IdentitySlug]; len(identity) > 0 {
		file.Routes = append(file.Routes, loopbackRoute(in))
		file.Upstreams = append(file.Upstreams, loopbackUpstream(in, identity))
	}
	for _, slug := range deployed {
		file.Routes = append(file.Routes, internalRoute(in, slug))
	}
	revision, err := revisionRoute(in)
	if err != nil {
		return ApisixFile{}, err
	}
	file.Routes = append(file.Routes, revision)
	if metrics, published := metricsRoute(in); published {
		file.Routes = append(file.Routes, metrics)
	}
	return file, nil
}

// externalRoute renders a route of a fragment on the application hostname for one group of its
// methods, with the values of its traffic class. Its upstream is always the deployable that ships
// the fragment.
func externalRoute(in Inputs, slug Slug, route FragmentRoute, methods []string) Route {
	rendered := publicRoute(in, in.Installation.ApplicationHostname, slug, route.Paths, methods)
	if slices.Contains(route.Paths, remainder) {
		rendered.Vars = append(rendered.Vars, outsideTheReservedPrefixes...)
	}
	switch {
	case route.auth() == AuthRequired:
		rendered.Plugins["forward-auth"] = forwardAuth(in.Defaults)
	case slug != IdentitySlug:
		rendered.Plugins["traffic-label"] = cookieClearing()
	}
	if route.traffic() == TrafficWebSocket {
		rendered = webSocketRoute(in, rendered)
	}
	return withClass(in, rendered, route.traffic(), route.auth())
}

// publicRoute renders a route of the external listener on one public hostname, to the upstream that
// the slug names, with the plugins of every external route. Its name, like its id, carries its
// methods, because metrics are labelled by route name.
func publicRoute(in Inputs, hostname string, slug Slug, paths, methods []string) Route {
	return Route{
		ID:         externalRouteID(slug, paths, methods),
		Name:       routeName(slug, paths, methods),
		Host:       hostname,
		URIs:       paths,
		Methods:    methods,
		Vars:       onListener(in.Defaults.Listeners.ExternalPort),
		UpstreamID: string(slug),
		Plugins:    externalPlugins(in.Defaults),
	}
}

// externalPlugins are the plugins of every route of the external listener, on both hostnames. The
// request ID that forward-auth sends to Identity, whose contract requires one on every call
// (section 04), comes from the telemetry rule's request-id.
func externalPlugins(defaults Defaults) map[string]any {
	return map[string]any{
		"response-rewrite": ResponseRewrite{Headers: &ResponseHeaders{Set: map[string]string{
			"Strict-Transport-Security": defaults.StrictTransportSecurity,
		}}},
	}
}

// upstream renders the upstream of one deployable. Edge sends the name derived from the slug as
// Host and verifies the upstream's certificate against it, and never retries (section 06).
func upstream(slug Slug, instances []Instance) Upstream {
	nodes := make([]Node, len(instances))
	for i, instance := range instances {
		nodes[i] = Node{Host: instance.Address, Port: instance.Port, Weight: instance.Weight}
	}
	return Upstream{
		ID:           string(slug),
		Name:         string(slug),
		Type:         "roundrobin",
		Scheme:       "https",
		PassHost:     "rewrite",
		UpstreamHost: string(slug),
		TLS:          UpstreamTLS{Verify: true},
		Retries:      0,
		Nodes:        nodes,
	}
}

// externalRouteID is the id of a route of the external listener. The trial load derives it for each
// route of a fragment too, to name the fragment of a route that the trial instance did not load.
func externalRouteID(slug Slug, paths, methods []string) string {
	return routeID(externalListener, slug, paths, methods)
}

// routeName is a route's name: the slug, the methods and the paths, so that two routes on the same
// paths keep their metrics apart, because metric labels use the name. A route that answers every
// method, as an internal route does, names none.
func routeName(slug Slug, paths, methods []string) string {
	words := []string{string(slug)}
	if len(methods) > 0 {
		words = append(words, strings.Join(methods, ","))
	}
	return strings.Join(append(words, paths...), " ")
}

// onListener is the condition that binds a route to one listener. A route without it answers on
// every listener.
func onListener(port int) [][]any {
	return [][]any{{"server_port", "==", port}}
}

// outsideTheReservedPrefixes keeps Authoring's remainder off the paths that design section 03
// leaves to Edge: an unclaimed path under /api/, and every path under /internal in any case, as
// underAPI and underInternal tell them apart. Such a request finds no route, and Edge answers 404.
var outsideTheReservedPrefixes = [][]any{
	{"uri", "!", "~~", pathAndUnder("/api")},
	{"uri", "!", "~*", pathAndUnder("/internal")},
}

// routeID derives a route's id from its listener, the deployable's slug, its paths and its methods,
// so that the id stays the same while they do, and two routes on the same paths with other methods
// get their own ids. The hash reads the sorted paths and then the sorted methods, one per line; a
// path starts with / and a method never does. APISIX allows at most 64 characters of
// [a-zA-Z0-9._-].
func routeID(on listener, slug Slug, paths, methods []string) string {
	sortedPaths, sortedMethods := slices.Sorted(slices.Values(paths)), slices.Sorted(slices.Values(methods))
	return string(on) + "." + string(slug) + "." + digest([]byte(strings.Join(slices.Concat(sortedPaths, sortedMethods), "\n")))
}

// digest is the first 12 hexadecimal digits of the SHA-256 hash of text, which a route's id and a
// shared limit's group end with.
func digest(text []byte) string {
	sum := sha256.Sum256(text)
	return hex.EncodeToString(sum[:6])
}

// listener names the listener that carries a route, as the route's id begins with it. The control
// listener carries no route of the file.
type listener string

const (
	externalListener listener = "external"
	internalListener listener = "internal"
	loopbackListener listener = "loopback"
)
