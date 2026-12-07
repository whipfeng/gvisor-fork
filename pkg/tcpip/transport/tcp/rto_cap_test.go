package tcp

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// TestCapRTOBackoff pins the overlay RTO backoff cap: it must only shorten an
// RTO that exceeds the cap, and a zero cap must preserve RFC behavior.
func TestCapRTOBackoff(t *testing.T) {
	for _, tc := range []struct {
		name string
		rto  time.Duration
		cap  time.Duration
		want time.Duration
	}{
		{"disabled", 2 * time.Second, 0, 2 * time.Second},
		{"clamped", 2 * time.Second, time.Second, time.Second},
		{"below", 500 * time.Millisecond, time.Second, 500 * time.Millisecond},
		{"equal", time.Second, time.Second, time.Second},
		{"zero-rto", 0, time.Second, 0},
	} {
		if got := capRTOBackoff(tc.rto, tc.cap); got != tc.want {
			t.Errorf("%s: capRTOBackoff(%v, %v) = %v, want %v", tc.name, tc.rto, tc.cap, got, tc.want)
		}
	}
}

func TestRTOInvalidatesPendingUndo(t *testing.T) {
	st := stack.New(stack.Options{})
	defer st.Close()

	ep := &Endpoint{stack: st}
	ep.scoreboard = NewSACKScoreboard(1460, 0)
	now := st.Clock().NowMonotonic()

	s := &sender{
		ep: ep,
		TCPSenderState: TCPSenderState{
			SndCwnd: 10, Ssthresh: 10,
			SndUna: 1, SndNxt: 2,
			RTO:          time.Second,
			FastRecovery: TCPFastRecoveryState{Active: true},
		},
		state:                         tcpip.SACKRecovery,
		maxRTO:                        time.Minute,
		maxRetries:                    1,
		firstRetransmittedSegXmitTime: now,
		undoValid:                     true, undoPending: true,
		undoCwnd: 100, undoSsthresh: 80,
		writeList: protectedWriteList{
			set: make(map[*segment]struct{}),
		},
	}
	s.cc = newCubicCC(s)
	s.resendTimer = timer{
		state:  timerStateEnabled,
		clock:  st.Clock(),
		target: now,
	}

	seg := newOutgoingSegment(
		stack.TransportEndpointID{}, st.Clock(),
		buffer.MakeWithData([]byte{0}),
	)
	seg.sequenceNumber = 1
	seg.flags = header.TCPFlagAck
	seg.xmitCount = 2
	s.writeList.PushBack(seg)
	defer func() {
		ep.mu.Lock()
		defer ep.mu.Unlock()
		s.updateWriteNext(nil)
		s.writeList.Remove(seg)
		seg.DecRef()
	}()

	beforeUndo := st.Stats().TCP.SpuriousRecoveryUndo.Value()
	beforeTimeouts := st.Stats().TCP.Timeouts.Value()

	ep.mu.Lock()
	err := s.retransmitTimerExpired()
	ep.mu.Unlock()

	if _, ok := err.(*tcpip.ErrTimeout); !ok {
		t.Fatalf("retransmitTimerExpired() = %T %v, want *tcpip.ErrTimeout", err, err)
	}
	if got := st.Stats().TCP.Timeouts.Value(); got != beforeTimeouts+1 {
		t.Fatalf("Timeouts = %d, want %d", got, beforeTimeouts+1)
	}
	if got := st.Stats().TCP.SpuriousRecoveryUndo.Value(); got != beforeUndo {
		t.Fatalf("RTO applied undo: counter %d -> %d", beforeUndo, got)
	}
	if s.undoValid || s.undoPending {
		t.Fatalf("undo state survived RTO: valid=%v pending=%v", s.undoValid, s.undoPending)
	}
	if s.state != tcpip.RTORecovery || s.FastRecovery.Active {
		t.Fatalf("bad recovery state: state=%v fastActive=%v", s.state, s.FastRecovery.Active)
	}
	if s.SndCwnd != 1 || s.Ssthresh != 7 {
		t.Fatalf("RTO state restored: cwnd=%d ssthresh=%d, want 1/7", s.SndCwnd, s.Ssthresh)
	}
}
