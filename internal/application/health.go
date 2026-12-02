package application

import "net/http"

// deployableUpstream renders the upstream of a deployable: its instances, health-checked (section
// 07).
func deployableUpstream(in Inputs, slug Slug, instances []Instance) Upstream {
	rendered := upstream(slug, instances)
	rendered.Checks = healthChecks(in.Defaults.HealthChecks)
	return rendered
}

// healthChecks renders the health checks of a deployable's upstream (section 07). The active check
// calls the readiness endpoint of the shared service library over TLS and verifies the instance,
// and every deployable serves that endpoint on its own port, Collaboration and Authoring included.
// The passive check counts the status 502 alone, which Edge answers when it cannot connect: APISIX
// reports a failed connection or a timeout to it only when it retries, and Edge never retries,
// while 429, 500 and 503 are answers of a domain service that would take a healthy instance out.
// APISIX counts the status that the caller receives, so a 502 that an instance answers itself takes
// it out too. Only the active check makes an instance healthy again.
func healthChecks(defaults HealthCheckDefaults) *HealthChecks {
	active := defaults.Active
	return &HealthChecks{
		Active: ActiveCheck{
			Type:                   "https",
			HTTPPath:               defaults.ReadinessPath,
			Timeout:                active.TimeoutS.Duration().Seconds(),
			HTTPSVerifyCertificate: true,
			Healthy:                ActiveHealthy{Interval: active.IntervalS, HTTPStatuses: []int{http.StatusOK}, Successes: active.Successes},
			Unhealthy: ActiveUnhealthy{
				Interval: active.IntervalS, HTTPFailures: active.Failures, TCPFailures: active.Failures, Timeouts: active.Failures,
			},
		},
		Passive: PassiveCheck{
			Healthy: PassiveHealthy{Successes: 0},
			Unhealthy: PassiveUnhealthy{
				HTTPStatuses: []int{http.StatusBadGateway}, HTTPFailures: defaults.Passive.BadGateways, TCPFailures: 0, Timeouts: 0,
			},
		},
	}
}
