package auth

import (
	"context"
	"errors"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	semconv "go.opentelemetry.io/otel/semconv/v1.45.0"
	"golang.org/x/oauth2"
)

const meterName = "github.com/neticdk/go-token-handler/internal/auth"

// Attribute keys of the login and refresh metrics. Values come from the
// configuration or a fixed list, never from a request.
const (
	// ProviderKey is the configured name of the identity provider.
	ProviderKey = attribute.Key("token_handler.provider")
	// LoginOutcomeKey is started, completed or failed.
	LoginOutcomeKey = attribute.Key("token_handler.login.outcome")
)

// Login outcomes.
const (
	LoginStarted   = "started"
	LoginCompleted = "completed"
	LoginFailed    = "failed"
)

// Reasons a login fails, reported as error.type.
const (
	errInvalidRequest  = "invalid_request"
	errUnknownLogin    = "unknown_login"
	errIssuerMismatch  = "issuer_mismatch"
	errCodeExchange    = "code_exchange"
	errInvalidIDToken  = "invalid_id_token"
	errInternal        = "internal"
	errUnknownProvider = "unknown_provider"
	errTimeout         = "timeout"
)

// oauth2Errors are the token endpoint error codes of RFC 6749 section
// 5.2. A refresh failure with one of them reports it as error.type.
var oauth2Errors = map[string]bool{
	"invalid_request":        true,
	"invalid_client":         true,
	"invalid_grant":          true,
	"unauthorized_client":    true,
	"unsupported_grant_type": true,
	"invalid_scope":          true,
}

type metrics struct {
	logins    metric.Int64Counter
	refreshes metric.Int64Counter
}

func newMetrics(mp metric.MeterProvider) (*metrics, error) {
	m := mp.Meter(meterName)
	logins, err := m.Int64Counter("token_handler.logins",
		metric.WithUnit("{login}"),
		metric.WithDescription("Logins started, completed and failed."))
	if err != nil {
		return nil, err
	}
	refreshes, err := m.Int64Counter("token_handler.token.refreshes",
		metric.WithUnit("{refresh}"),
		metric.WithDescription("Access token refreshes at the identity provider. Failed ones have error.type."))
	if err != nil {
		return nil, err
	}
	return &metrics{logins: logins, refreshes: refreshes}, nil
}

// login counts a login outcome. provider is empty when the request named
// no configured provider; errType is empty unless the login failed.
func (m *metrics) login(ctx context.Context, outcome, provider, errType string) {
	attrs := []attribute.KeyValue{LoginOutcomeKey.String(outcome)}
	if provider != "" {
		attrs = append(attrs, ProviderKey.String(provider))
	}
	if errType != "" {
		attrs = append(attrs, semconv.ErrorTypeKey.String(errType))
	}
	m.logins.Add(ctx, 1, metric.WithAttributes(attrs...))
}

// refresh counts a token refresh, with error.type when err is not nil.
func (m *metrics) refresh(ctx context.Context, provider string, err error) {
	attrs := []attribute.KeyValue{}
	if provider != "" {
		attrs = append(attrs, ProviderKey.String(provider))
	}
	if err != nil {
		attrs = append(attrs, semconv.ErrorTypeKey.String(refreshErrorType(err)))
	}
	m.refreshes.Add(ctx, 1, metric.WithAttributes(attrs...))
}

// refreshErrorType reduces a refresh error to a small, fixed set of
// values. The provider's error description never becomes an attribute.
func refreshErrorType(err error) string {
	var re *oauth2.RetrieveError
	switch {
	case errors.As(err, &re) && oauth2Errors[re.ErrorCode]:
		return re.ErrorCode
	case errors.Is(err, context.DeadlineExceeded):
		return errTimeout
	case errors.Is(err, errNoProvider):
		return errUnknownProvider
	default:
		return semconv.ErrorTypeOther.Value.AsString()
	}
}
