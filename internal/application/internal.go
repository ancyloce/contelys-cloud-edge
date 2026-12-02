package application

import (
	"maps"
	"regexp"
	"slices"
)

// deployables are the slugs of the instances file that name a deployable, in order: every slug but
// Edge's own and Keycloak's, which is an infrastructure product.
func deployables(instances Instances) []Slug {
	var slugs []Slug
	for _, slug := range slices.Sorted(maps.Keys(instances)) {
		if slug != EdgeSlug && slug != KeycloakSlug {
			slugs = append(slugs, slug)
		}
	}
	return slugs
}

// internalRoute renders the route of the internal listener that reaches the deployable slug under
// its slug: /<slug>/<path>, for every method and under any host (section 03). Edge removes the slug
// from the decoded, normalized path, which is the only path rewrite it performs, and forwards the
// rest of the call unchanged, the caller's Authorization and X-Request-Id among it. The route runs
// no authentication plugin and no limit, and the api class's timeouts bound the call (section 07).
func internalRoute(in Inputs, slug Slug) Route {
	prefix := "/" + string(slug)
	paths := []string{prefix + "/*"}
	api := in.Defaults.TrafficClasses.API.UpstreamTimeoutsMS
	route := Route{
		ID:         routeID(internalListener, slug, paths, nil),
		Name:       routeName(slug, paths, nil),
		URIs:       paths,
		Vars:       onListener(in.Defaults.Listeners.InternalPort),
		UpstreamID: string(slug),
		Plugins: map[string]any{"proxy-rewrite": ProxyRewrite{
			RegexURI: []string{"^" + regexp.QuoteMeta(prefix) + "/(.*)", "/$1"},
		}},
		Timeout: timeouts(api.Connect.Duration(), api.Send.Duration(), api.Read.Duration()),
	}
	if slug == IdentitySlug {
		// Only Edge reaches Identity's authentication endpoint, through its loopback listener
		// (section 04). Its path finds no route here, in any letters.
		route.Vars = append(route.Vars, []any{"uri", "!", "~*", pathAndUnder(prefix + in.Defaults.Identity.AuthenticationPath)})
	}
	return route
}
