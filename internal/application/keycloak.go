package application

import "net/http"

// keycloakRoutes renders the routes of the authentication hostname, which publish Keycloak's
// sign-in pages for the application realm and nothing else of Keycloak (ADR 0064): the
// authorization endpoint, the pages under login-actions/, and the files of the login theme under
// /resources/ with any version tag, because Keycloak's tag is random and changes with upgrades.
// The routes are part of Edge's own template, because Keycloak is an infrastructure product and
// ships no route fragment. They are anonymous and belong to the authentication traffic class,
// whose limits ticket 16 renders. Edge clears the reserved headers on the whole
// external listener, and Authorization among them, which no published path needs. No route clears
// the Cookie header here, because Keycloak's pages depend on Keycloak's own cookies, and the session
// cookie is host-only for the application hostname, so a browser never sends it here.
func keycloakRoutes(in Inputs) []Route {
	realm := "/realms/" + in.Defaults.Keycloak.ApplicationRealm
	families := []struct{ paths, methods []string }{
		{[]string{realm + "/protocol/openid-connect/auth"}, []string{http.MethodGet}},
		{[]string{realm + "/login-actions/*"}, []string{http.MethodGet, http.MethodPost}},
		// Mail scanners send HEAD to the link of an action email, which Keycloak answers without
		// using the link up.
		{[]string{realm + "/login-actions/action-token"}, []string{http.MethodHead}},
		{[]string{"/resources/*"}, []string{http.MethodGet}},
	}
	routes := make([]Route, len(families))
	for i, family := range families {
		routes[i] = Route{
			ID:         routeID("external", KeycloakSlug, family.paths, family.methods),
			Name:       routeName(KeycloakSlug, family.paths, family.methods),
			Host:       in.Installation.AuthenticationHostname,
			URIs:       family.paths,
			Methods:    family.methods,
			Vars:       onListener(in.Defaults.Listeners.ExternalPort),
			UpstreamID: string(KeycloakSlug),
			Plugins:    externalPlugins(in.Defaults),
		}
	}
	return routes
}
