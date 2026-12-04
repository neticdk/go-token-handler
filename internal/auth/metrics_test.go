package auth

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"golang.org/x/oauth2"
)

func TestRefreshErrorType(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{&oauth2.RetrieveError{ErrorCode: "invalid_grant", ErrorDescription: "Session not active"}, "invalid_grant"},
		{fmt.Errorf("oauth2: %w", &oauth2.RetrieveError{ErrorCode: "invalid_client"}), "invalid_client"},
		{&oauth2.RetrieveError{ErrorCode: "user-4711-is-locked"}, "_OTHER"},
		{&oauth2.RetrieveError{}, "_OTHER"},
		{fmt.Errorf("post: %w", context.DeadlineExceeded), "timeout"},
		{fmt.Errorf("%w %q", errNoProvider, "gone"), "unknown_provider"},
		{errors.New("connection refused"), "_OTHER"},
	}
	for i, tt := range tests {
		assert.Equal(t, tt.want, refreshErrorType(tt.err), "case %d", i)
	}
}
