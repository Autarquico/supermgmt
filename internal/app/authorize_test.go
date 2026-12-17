package app

import (
	"strings"
	"testing"

	smerr "github.com/autarquico/supermgmt/internal/errors"
	"github.com/autarquico/supermgmt/internal/policy"
)

func TestDenialsNameTheRuleOrGateThatRefused(t *testing.T) {
	t.Parallel()
	cases := map[smerr.Reason]string{
		smerr.ReasonDestructiveGate: "allow_destructive",
		smerr.ReasonSelfApproval:    "allow_self_approval",
		smerr.ReasonDefaultDeny:     "no rule allows this",
		smerr.ReasonDenyRule:        "deny rule",
		smerr.ReasonScopeDenied:     "scopes",
	}
	for reason, want := range cases {
		err := decisionError(policy.Result{Decision: policy.DecisionDeny, Reason: reason})
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want mention of %q", reason, err, want)
		}
	}
}
