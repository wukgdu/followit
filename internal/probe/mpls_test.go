package probe

import (
	"testing"

	"github.com/wukgdu/followit/internal/engine"
)

func TestNotificationToResultCopiesMPLS(t *testing.T) {
	stack := []engine.MPLSStackEntry{{Label: 100048, TC: 1, S: true, TTL: 4}}
	n := engine.Notification{Outcome: engine.OutcomeHop, MPLS: stack}
	res := notificationToResult(n, true)
	if res.Outcome != OutcomeHop || len(res.MPLS) != 1 || res.MPLS[0] != stack[0] {
		t.Fatalf("result MPLS = %+v", res.MPLS)
	}
	stack[0].Label = 7
	res.MPLS[0].TTL = 99
	if n.MPLS[0].Label != 7 || res.MPLS[0].Label != 100048 || res.MPLS[0].TTL != 99 {
		t.Fatalf("MPLS slice aliased: n=%+v res=%+v", n.MPLS, res.MPLS)
	}
	if got := notificationToResult(engine.Notification{Outcome: engine.OutcomeError}, false); got.MPLS != nil {
		t.Fatalf("error result has MPLS: %+v", got.MPLS)
	}
}
