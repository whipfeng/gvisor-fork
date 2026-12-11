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

// TestE2EFallbackFragmentsInner：E2E hook 已安装但本包返回 fallback（optional
// 模式无会话）时，大包不能整包塞进一个明文 IPIP 外层；必须先按 route MTU 分片
// 内层，再逐片明文封装。修复前这里只会出一个 1420B 外层。
func TestE2EFallbackFragmentsInner(t *testing.T) {
	const (
		srcNIC    = 1
		egressNIC = 2
		innerMTU  = 1109
	)
	srcAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 1})
	dstAddr := tcpip.AddrFrom4([4]byte{192, 0, 2, 2})
	egressEIP := tcpip.AddrFrom4([4]byte{203, 0, 113, 99})

	s := stack.New(stack.Options{
		NetworkProtocols: []stack.NetworkProtocolFactory{ipv4.NewProtocol},
	})
	srcEP := channel.New(512, 1600, "")
	egressEP := channel.New(512, 1600, "")
	if err := s.CreateNIC(srcNIC, srcEP); err != nil {
		t.Fatalf("CreateNIC(src): %v", err)
	}
	if err := s.CreateNIC(egressNIC, egressEP); err != nil {
		t.Fatalf("CreateNIC(egress): %v", err)
	}
	if err := s.SetForwardingDefaultAndAllNICs(ipv4.ProtocolNumber, true); err != nil {
		t.Fatalf("SetForwardingDefaultAndAllNICs: %v", err)
	}
	if err := s.AddProtocolAddress(srcNIC, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: srcAddr, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(src): %v", err)
	}
	if err := s.AddProtocolAddress(egressNIC, tcpip.ProtocolAddress{
		Protocol:          ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{203, 0, 113, 1}), PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(egress): %v", err)
	}
	s.SetIPIPSourceAddress(srcAddr)

	// Hook installed but declines this packet → plaintext fallback.
	s.SetE2EHooks(func(tcpip.Address, []byte, uint32) ([]stack.E2ESealed, bool, bool) {
		return nil, false, false
	}, nil)

	s.SetRouteSelector(func(_, dst tcpip.Address) stack.RouteDecision {
		if dst == egressEIP {
			// Outer route must stay direct, otherwise IPIP recurses.
			return stack.RouteDecision{EgressNIC: egressNIC, MeshEgress: true}
		}
		return stack.RouteDecision{
			EgressNIC:  egressNIC,
			NeedIPIP:   true,
			EgressEIP:  egressEIP,
			MeshEgress: true,
			InnerMTU:   innerMTU,
		}
	})

	raw := buildForwardedDFPacket(srcAddr, dstAddr, 1400) // 1420 > inner MTU
	pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
	srcEP.InjectInbound(ipv4.ProtocolNumber, pkt)
	pkt.DecRef()

	var outers []header.IPv4
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(outers) < 2 {
		p := egressEP.Read()
		if p == nil {
			time.Sleep(2 * time.Millisecond)
			continue
		}
		if p.NetworkProtocolNumber == ipv4.ProtocolNumber && len(p.NetworkHeader().Slice()) >= header.IPv4MinimumSize {
			h := header.IPv4(append([]byte(nil), p.NetworkHeader().Slice()...))
			if h.Protocol() == 4 { // IPIP outer
				outers = append(outers, h)
			}
		}
		p.DecRef()
	}

	if len(outers) < 2 {
		t.Fatalf("fallback packet must be inner-fragmented into >=2 IPIP outers, got %d", len(outers))
	}
	for i, h := range outers {
		if h.DestinationAddress() != egressEIP {
			t.Fatalf("outer %d dst=%s, want %s", i, h.DestinationAddress(), egressEIP)
		}
		if total := int(h.TotalLength()); total > 1600 {
			t.Fatalf("outer %d total=%d exceeds link MTU", i, total)
		}
	}
}
