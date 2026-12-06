//go:build scenario

package scenario

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/moby/moby/api/types/container"
	"github.com/testcontainers/testcontainers-go"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.yaml.in/yaml/v3"
)

// alertsDir is the directory of Edge's alert rules, in the module (Edge ADR 0002).
const alertsDir = "../../alerts"

// alertRules is the file of the rules, and alertTests the file of their tests.
const (
	alertRules = "edge.rules.yaml"
	alertTests = "edge.rules.test.yaml"
)

// alertRule is one rule of the file: the alert's name, its expression and how long the expression
// must hold before the alert fires.
type alertRule struct {
	Alert string        `yaml:"alert"`
	Expr  string        `yaml:"expr"`
	For   time.Duration `yaml:"for"`
}

// readAlertRules returns the rule file as Edge ships it.
func readAlertRules(t *testing.T) string {
	t.Helper()
	content, err := os.ReadFile(filepath.Join(alertsDir, alertRules))
	if err != nil {
		t.Fatal(err)
	}
	return string(content)
}

// parseAlertRules returns the rules of the file.
func parseAlertRules(t *testing.T) []alertRule {
	t.Helper()
	var file struct {
		Groups []struct {
			Rules []alertRule `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal([]byte(readAlertRules(t)), &file); err != nil {
		t.Fatalf("%s: %v", alertRules, err)
	}
	var rules []alertRule
	for _, group := range file.Groups {
		rules = append(rules, group.Rules...)
	}
	if len(rules) == 0 {
		t.Fatalf("%s holds no rule", alertRules)
	}
	return rules
}

// alertRuleNamed is the rule of the file that names the alert.
func alertRuleNamed(t *testing.T, alert string) alertRule {
	t.Helper()
	rules := parseAlertRules(t)
	i := slices.IndexFunc(rules, func(rule alertRule) bool { return rule.Alert == alert })
	if i < 0 {
		t.Fatalf("%s holds no rule %s", alertRules, alert)
	}
	return rules[i]
}

// selectorWithLabels is a series selector with its labels in braces, and selectorOrGrouping what
// holds labels or text but no series of its own: a selector's braces, a grouping, a range and a
// string.
var (
	selectorWithLabels = regexp.MustCompile(`([a-zA-Z_:][a-zA-Z0-9_:]*)\{[^}]*\}`)
	negativeMatcher    = regexp.MustCompile(`([a-zA-Z_][a-zA-Z0-9_]*)!="([^"]*)"`)
	selectorOrGrouping = regexp.MustCompile(`\{[^}]*\}|\b(?:by|without|on|ignoring)\s*\([^)]*\)|\[[^\]]*\]|"[^"]*"`)
	wordOfPromQL       = regexp.MustCompile(`\b[a-zA-Z_:][a-zA-Z0-9_:]*\b`)
)

// promQLWords are the words of the rules' expressions that are PromQL's own and name no series.
var promQLWords = []string{"sum", "max", "min", "rate", "increase", "histogram_quantile", "time", "by", "and", "or", "unless", "bool"}

// selectorsOf returns the series selectors of a rule's expression: each one with its labels in
// braces, each bare name of a series, and for each negative matcher the selector of the series that
// it leaves out, which a negative matcher of a value that never occurs would match without one.
func selectorsOf(expression string) []string {
	var selectors []string
	add := func(selector string) {
		if !slices.Contains(selectors, selector) {
			selectors = append(selectors, selector)
		}
	}
	for _, match := range selectorWithLabels.FindAllStringSubmatch(expression, -1) {
		add(match[0])
		for _, negative := range negativeMatcher.FindAllStringSubmatch(match[0], -1) {
			add(fmt.Sprintf("%s{%s=%q}", match[1], negative[1], negative[2]))
		}
	}
	for _, word := range wordOfPromQL.FindAllString(selectorOrGrouping.ReplaceAllString(selectorWithLabels.ReplaceAllString(expression, " "), " "), -1) {
		if !slices.Contains(promQLWords, word) {
			add(word)
		}
	}
	return selectors
}

// The alert rules fire on what they name (ticket 20): the 5xx responses that Edge generates, the
// failures and the latency of the authentication call, the shared limiter, an upstream with no
// healthy instance, a revision that an instance has not applied, and the expiry of Edge's
// certificates after 21 and after 7 days. promtool runs the tests that ship beside the rules, which
// give each rule series on which it must fire and series on which it must not.
func TestTheAlertRulesFireOnWhatTheyName(t *testing.T) {
	t.Parallel()
	directory, err := filepath.Abs(alertsDir)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	c, err := testcontainers.GenericContainer(ctx, testcontainers.GenericContainerRequest{
		ContainerRequest: testcontainers.ContainerRequest{
			Image:      prometheusImage,
			Entrypoint: []string{"promtool"},
			Cmd:        []string{"test", "rules", "/alerts/" + alertTests},
			WorkingDir: "/alerts",
			HostConfigModifier: func(hc *container.HostConfig) {
				hc.Binds = append(hc.Binds, directory+":/alerts:ro")
			},
			WaitingFor: wait.ForExit().WithExitTimeout(time.Minute),
		},
		Started: true,
	})
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("run promtool: %v", err)
	}
	state, err := c.State(ctx)
	if err != nil {
		t.Fatal(err)
	}
	logs, err := c.Logs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(logs)
	if err != nil {
		t.Fatal(err)
	}
	if state.ExitCode != 0 || !strings.Contains(string(output), "SUCCESS") {
		t.Errorf("promtool test rules exited %d:\n%s", state.ExitCode, output)
	}
}

// ruleState is an alert rule as Prometheus's API describes it.
type ruleState struct {
	Name           string    `json:"name"`
	Health         string    `json:"health"`
	LastError      string    `json:"lastError"`
	LastEvaluation time.Time `json:"lastEvaluation"`
}

// loadedRules returns the alert rules that Prometheus has loaded.
func (tel *telemetry) loadedRules(t *testing.T) []ruleState {
	t.Helper()
	var answer struct {
		Data struct {
			Groups []struct {
				Rules []ruleState `json:"rules"`
			} `json:"groups"`
		} `json:"data"`
	}
	tel.api(t, "/api/v1/rules?type=alert", &answer)
	var rules []ruleState
	for _, group := range answer.Data.Groups {
		rules = append(rules, group.Rules...)
	}
	return rules
}

// rulesReadOnlyScrapedSeries checks that Prometheus evaluates every rule of the file without an
// error and holds a series for every selector of every rule, so that no rule reads a series or a
// label that does not exist (ticket 20): a rule test alone passes on invented series. The
// scenario's traffic must have made each series exist first.
func (tel *telemetry) rulesReadOnlyScrapedSeries(t *testing.T) {
	t.Helper()
	rules := parseAlertRules(t)
	for _, rule := range rules {
		selectors := selectorsOf(rule.Expr)
		if len(selectors) == 0 {
			t.Errorf("%s: its expression names no series: %s", rule.Alert, rule.Expr)
		}
		for _, selector := range selectors {
			tel.eventually(t, selector, anySeries)
		}
	}
	var loaded []ruleState
	poll(t, func() bool {
		loaded = tel.loadedRules(t)
		return len(loaded) == len(rules) &&
			!slices.ContainsFunc(loaded, func(rule ruleState) bool { return rule.Health != "ok" })
	}, func() string {
		return fmt.Sprintf("Prometheus evaluates the rules with an error or not at all: %+v", loaded)
	})
}

// silent waits until Prometheus has evaluated the alert's rule after since, and checks that the
// alert is neither pending nor firing.
func (tel *telemetry) silent(t *testing.T, alert string, since time.Time) {
	t.Helper()
	var loaded []ruleState
	poll(t, func() bool {
		loaded = tel.loadedRules(t)
		return slices.ContainsFunc(loaded, func(rule ruleState) bool {
			return rule.Name == alert && rule.LastEvaluation.After(since)
		})
	}, func() string {
		return fmt.Sprintf("Prometheus has not evaluated %s since %v: %+v", alert, since, loaded)
	})
	if alerts := tel.query(t, `ALERTS{alertname="`+alert+`"}`); len(alerts) != 0 {
		t.Errorf("%s is %v, want it silent", alert, alerts)
	}
}

// firing waits until the alert fires in Prometheus, which takes the rule's duration once its
// expression holds, and fails once telemetryDeadline has passed beyond that.
func (tel *telemetry) firing(t *testing.T, alert string) {
	t.Helper()
	rule := alertRuleNamed(t, alert)
	pollWithin(t, rule.For+telemetryDeadline, func() bool {
		return len(tel.query(t, `ALERTS{alertname="`+alert+`",alertstate="firing"}`)) > 0
	}, func() string {
		return fmt.Sprintf("%s does not fire: %v", alert, tel.query(t, `ALERTS{alertname="`+alert+`"}`))
	})
}
