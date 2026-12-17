package ipv4_test

import (
	"testing"
	"time"

	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

// These tests pin the tunnel-protocol ownership contract: a handler that
// claims a packet (Consumed) must never fall through to unknown-transport
// handling, which would emit an ICMP protocol-unreachable for every keepalive,
// partial fragment or policy drop. Unhandled packets keep the old fall-through
// behavior, and Delivered packets are processed as inner IPv4.

const tunnelTestProto = 253

var (
	tunnelTestLocalAddr = [4]byte{203, 0, 113, 1}
	tunnelTestPeerAddr  = [4]byte{203, 0, 113, 2}
)

type tunnelFunc struct {
	fn func(*stack.PacketBuffer) (*stack.PacketBuffer, stack.TunnelResult)
}

func (t tunnelFunc) Number() tcpip.TransportProtocolNumber { return tunnelTestProto }
func (t tunnelFunc) Decapsulate(pkt *stack.PacketBuffer) (*stack.PacketBuffer, stack.TunnelResult) {
	return t.fn(pkt)
}

type egressPkt struct {
	ip    header.IPv4
	trans []byte
}

func newTunnelTestStack(t *testing.T, handler stack.TunnelProtocol) (*stack.Stack, *channel.Endpoint) {
	t.Helper()
	s := stack.New(stack.Options{NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol}})
	ep := channel.New(128, 1600, "")
	if err := s.CreateNIC(1, ep); err != nil {
		t.Fatalf("CreateNIC: %v", err)
	}
	if err := s.AddProtocolAddress(1, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4(tunnelTestLocalAddr), PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress: %v", err)
	}
	s.SetRouteSelector(func(_, _ tcpip.Address) stack.RouteDecision {
		return stack.RouteDecision{EgressNIC: 1, MeshEgress: true}
	})
	if handler != nil {
		s.RegisterTunnelProtocol(handler)
	}
	return s, ep
}

func buildIPv4Packet(proto uint8, src, dst [4]byte, payload []byte) []byte {
	raw := make([]byte, header.IPv4MinimumSize+len(payload))
	ip := header.IPv4(raw)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(raw)),
		TTL:         64,
		Protocol:    proto,
		SrcAddr:     tcpip.AddrFrom4(src),
		DstAddr:     tcpip.AddrFrom4(dst),
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	copy(ip.Payload(), payload)
	return raw
}

func buildICMPEchoRequest() []byte {
	b := make([]byte, header.ICMPv4MinimumSize)
	m := header.ICMPv4(b)
	m.SetType(header.ICMPv4Echo)
	m.SetIdent(1)
	m.SetSequence(1)
	m.SetChecksum(0)
	m.SetChecksum(header.ICMPv4Checksum(m, 0))
	return b
}

func injectIPv4(t *testing.T, ep *channel.Endpoint, raw []byte) {
	t.Helper()
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	pkt.NetworkProtocolNumber = ipv4.ProtocolNumber
	pkt.RXChecksumValidated = true
	ep.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()
}

func drainEgress(ep *channel.Endpoint) []egressPkt {
	var out []egressPkt
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		p := ep.Read()
		if p == nil {
			time.Sleep(2 * time.Millisecond)
			continue
		}
		if p.NetworkProtocolNumber == ipv4.ProtocolNumber && len(p.NetworkHeader().Slice()) >= header.IPv4MinimumSize {
			out = append(out, egressPkt{
				ip:    header.IPv4(append([]byte(nil), p.NetworkHeader().Slice()...)),
				trans: append([]byte(nil), p.TransportHeader().Slice()...),
			})
		}
		p.DecRef()
	}
	return out
}

// A claimed packet that cannot produce an inner packet must be consumed
// silently — no ICMP.
func TestTunnelConsumedNoICMP(t *testing.T) {
	_, ep := newTunnelTestStack(t, tunnelFunc{fn: func(*stack.PacketBuffer) (*stack.PacketBuffer, stack.TunnelResult) {
		return nil, stack.TunnelResultConsumed
	}})
	injectIPv4(t, ep, buildIPv4Packet(tunnelTestProto, tunnelTestPeerAddr, tunnelTestLocalAddr, nil))
	if got := drainEgress(ep); len(got) != 0 {
		t.Fatalf("consumed packet produced %d egress packets (first proto=%d), want none", len(got), got[0].ip.Protocol())
	}
}

// An unclaimed packet keeps normal IPv4 processing: with no transport protocol
// registered, the stack must still answer protocol-unreachable.
func TestTunnelUnhandledFallsThrough(t *testing.T) {
	_, ep := newTunnelTestStack(t, tunnelFunc{fn: func(*stack.PacketBuffer) (*stack.PacketBuffer, stack.TunnelResult) {
		return nil, stack.TunnelResultUnhandled
	}})
	injectIPv4(t, ep, buildIPv4Packet(tunnelTestProto, tunnelTestPeerAddr, tunnelTestLocalAddr, nil))
	got := drainEgress(ep)
	if len(got) != 1 {
		t.Fatalf("unhandled packet egress=%d want 1 ICMP", len(got))
	}
	h := got[0]
	if h.ip.Protocol() != uint8(header.ICMPv4ProtocolNumber) || len(h.trans) < header.ICMPv4MinimumSize {
		t.Fatalf("unhandled packet egress proto=%d trans=%d, want ICMP", h.ip.Protocol(), len(h.trans))
	}
	icmp := header.ICMPv4(h.trans)
	if icmp.Type() != header.ICMPv4DstUnreachable || icmp.Code() != header.ICMPv4ProtoUnreachable {
		t.Fatalf("ICMP type=%d code=%d, want type=%d code=%d", icmp.Type(), icmp.Code(), header.ICMPv4DstUnreachable, header.ICMPv4ProtoUnreachable)
	}
}

// A delivered inner packet is processed by the stack: an inner ICMP echo
// request must produce an echo reply.
func TestTunnelDeliveredProcessesInner(t *testing.T) {
	_, ep := newTunnelTestStack(t, tunnelFunc{fn: func(pkt *stack.PacketBuffer) (*stack.PacketBuffer, stack.TunnelResult) {
		buf := pkt.Data().ToBuffer()
		inner := append([]byte(nil), buf.Flatten()...)
		buf.Release()
		innerPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(inner)})
		innerPkt.NetworkProtocolNumber = ipv4.ProtocolNumber
		innerPkt.NICID = pkt.NICID
		return innerPkt, stack.TunnelResultDelivered
	}})
	innerEcho := buildIPv4Packet(uint8(header.ICMPv4ProtocolNumber), tunnelTestPeerAddr, tunnelTestLocalAddr, buildICMPEchoRequest())
	injectIPv4(t, ep, buildIPv4Packet(tunnelTestProto, tunnelTestPeerAddr, tunnelTestLocalAddr, innerEcho))

	got := drainEgress(ep)
	if len(got) != 1 {
		t.Fatalf("delivered inner egress=%d want 1 echo reply", len(got))
	}
	h := got[0]
	if h.ip.Protocol() != uint8(header.ICMPv4ProtocolNumber) || len(h.trans) < header.ICMPv4MinimumSize {
		t.Fatalf("inner egress proto=%d trans=%d, want ICMP", h.ip.Protocol(), len(h.trans))
	}
	if icmp := header.ICMPv4(h.trans); icmp.Type() != header.ICMPv4EchoReply {
		t.Fatalf("inner egress ICMP type=%d, want echo reply", icmp.Type())
	}
}
