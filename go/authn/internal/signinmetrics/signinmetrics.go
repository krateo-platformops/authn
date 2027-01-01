// Package signinmetrics counts, for operators, the sign-ins of persons by what
// had become of the person's previous session credential.
package signinmetrics

import (
	"context"
	"time"

	"github.com/krateo-platformops/authn/internal/helpers/kube/config/storage"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
)

// The values of the attribute remaining: how long a valid previous credential
// had left. Each begins at its lower bound.
const (
	Under15Minutes    = "under_15m"
	From15MinutesTo1H = "15m_to_1h"
	From1HTo12H       = "1h_to_12h"
	From12H           = "12h_or_more"
)

// Recorder counts sign-ins. It is told nothing about who signed in.
type Recorder struct{ previous metric.Int64Counter }

// New returns a Recorder whose counter starts at 0 for every state. Call it after
// telemetry.Setup; with the metrics off the counter does nothing.
func New() *Recorder {
	r := &Recorder{}
	r.previous, _ = otel.Meter("github.com/krateo-platformops/authn").Int64Counter(
		"authn.signin.previous_credential",
		metric.WithDescription("Total number of successful sign-ins of persons, by the state of the person's previous session credential."),
		metric.WithUnit("{request}"),
	)
	for _, s := range []storage.PreviousState{storage.PreviousNone, storage.PreviousEnded, storage.PreviousChanged, storage.PreviousUnknown} {
		r.previous.Add(context.Background(), 0, by(storage.Previous{State: s}))
	}
	for _, left := range []time.Duration{0, 15 * time.Minute, time.Hour, 12 * time.Hour} {
		r.previous.Add(context.Background(), 0, by(storage.Previous{State: storage.PreviousValid, Left: left}))
	}
	return r
}

// SignedIn counts one successful sign-in of a person, whose previous session
// credential was p.
func (r *Recorder) SignedIn(p storage.Previous) {
	r.previous.Add(context.Background(), 1, by(p))
}

// by is p as attributes. A state that isn't one of the set is unknown.
func by(p storage.Previous) metric.MeasurementOption {
	switch p.State {
	case storage.PreviousValid:
		return metric.WithAttributes(attribute.String("state", string(p.State)), attribute.String("remaining", remaining(p.Left)))
	case storage.PreviousNone, storage.PreviousEnded, storage.PreviousChanged:
		return metric.WithAttributes(attribute.String("state", string(p.State)))
	}
	return metric.WithAttributes(attribute.String("state", string(storage.PreviousUnknown)))
}

func remaining(left time.Duration) string {
	switch {
	case left < 15*time.Minute:
		return Under15Minutes
	case left < time.Hour:
		return From15MinutesTo1H
	case left < 12*time.Hour:
		return From1HTo12H
	}
	return From12H
}
