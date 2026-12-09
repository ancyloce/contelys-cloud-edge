package application

import (
	"fmt"
	"maps"
	"net/netip"
	"slices"
)

// check applies the rules of the instances file, the installation file and the route fragments.
// A broken rule of a fragment is a Refusal; a broken rule of the installation's own files is an
// error of its inputs.
func check(in Inputs) error {
	if err := checkRevision(in.Revision); err != nil {
		return err
	}
	for _, slug := range slices.Sorted(maps.Keys(in.Instances)) {
		if !slug.valid() {
			return fmt.Errorf("the instances file: %q is not a slug", slug)
		}
		// Every slug of the file lists an instance: the renderer writes a file for each of Edge's
		// own, and every other slug gets an upstream, which APISIX drops without an instance.
		if len(in.Instances[slug]) == 0 {
			return fmt.Errorf("the instances file: %s lists no instance", slug)
		}
		for i, instance := range in.Instances[slug] {
			switch {
			case instance.Address == "":
				return fmt.Errorf("the instances file: %s, instance %d: the address is empty", slug, i+1)
			// At a DNS name APISIX 3.21.0 can count an instance that its checks found unhealthy as
			// healthy again after a rendering (section 03, Q85 of Edge's plan). Edge's own instances get no
			// upstream, so no check counts them.
			case slug != EdgeSlug && !isIPAddress(instance.Address):
				return fmt.Errorf("the instances file: %s, instance %d: %q is no IP address", slug, i+1, instance.Address)
			case instance.Port < 1 || instance.Port > 65535:
				return fmt.Errorf("the instances file: %s, instance %d: %d is not a port", slug, i+1, instance.Port)
			case instance.Weight != 0 && instance.Weight != 1:
				return fmt.Errorf("the instances file: %s, instance %d: the weight is 1 to serve or 0 to drain, not %d", slug, i+1, instance.Weight)
			}
		}
		// A weight of 0 takes an instance out only while another instance of its upstream serves:
		// where every weight is 0, APISIX still sends every call to the instances (section 07).
		// Edge's own instances make no upstream: the load balancer drains them.
		if slug != EdgeSlug && !slices.ContainsFunc(in.Instances[slug], Instance.serves) {
			return fmt.Errorf("the instances file: %s: no instance serves, and the last one may not drain", slug)
		}
	}
	if len(in.Instances[EdgeSlug]) == 0 {
		return fmt.Errorf("the instances file lists no instance of %s", EdgeSlug)
	}
	// Every external route counts its shared limit in Valkey, which every installation has (ADR
	// 0011), at one address, which follows the primary in a production installation (section 05).
	switch n := len(in.Instances[ValkeySlug]); {
	case n == 0:
		return fmt.Errorf("the instances file lists no instance of %s, in which every external route counts its shared limit", ValkeySlug)
	case n > 1:
		return fmt.Errorf("the instances file lists %d instances of %s, and the shared limits reach it at one address", n, ValkeySlug)
	}

	installation := in.Installation
	if installation.ApplicationHostname == "" {
		return fmt.Errorf("the installation file: the application hostname is empty")
	}
	if installation.AuthenticationHostname == "" {
		return fmt.Errorf("the installation file: the authentication hostname is empty")
	}
	for _, address := range slices.Concat(installation.LoadBalancerAddresses, installation.CollectorAddresses) {
		if _, err := netip.ParseAddr(address); err == nil {
			continue
		}
		if _, err := netip.ParsePrefix(address); err != nil {
			return fmt.Errorf("the installation file: %q is neither an address nor a prefix", address)
		}
	}

	if err := CheckFragments(in.Fragments, in.Contracts); err != nil {
		return err
	}
	if len(in.Instances[IdentitySlug]) == 0 && requiresAuthentication(in.Fragments) {
		return fmt.Errorf("the instances file lists no instance of %s, which every route with auth: %s calls", IdentitySlug, AuthRequired)
	}
	return nil
}

// CheckFragments applies the rules of the route fragments that need no other input than the
// deployables' OpenAPI contracts: each directory name is a slug, each path keeps the rules of its
// fragment and is a path of the deployable's contract, and no two fragments claim one path. The
// renderer applies them to the contracts that it reads, and the target contract-test to each
// baseline of the shared contracts (ticket 26).
func CheckFragments(fragments []Fragment, contracts map[Slug][]string) error {
	for _, fragment := range fragments {
		if !fragment.Slug.valid() {
			return &Refusal{Fragment: fragment.Slug, Rule: "the directory name is not a slug"}
		}
		if err := checkPaths(fragment, contracts); err != nil {
			return err
		}
	}
	return checkConflicts(fragments)
}

// requiresAuthentication reports whether a route of the fragments needs an authenticated caller.
func requiresAuthentication(fragments []Fragment) bool {
	return slices.ContainsFunc(fragments, func(fragment Fragment) bool {
		return slices.ContainsFunc(fragment.Routes, func(route FragmentRoute) bool {
			return route.auth() == AuthRequired
		})
	})
}

// isIPAddress reports whether address is an IPv4 or IPv6 address, and no DNS name.
func isIPAddress(address string) bool {
	_, err := netip.ParseAddr(address)
	return err == nil
}
