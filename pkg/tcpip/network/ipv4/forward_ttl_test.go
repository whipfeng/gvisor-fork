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

// 回归：通用 unicast 转发入口必须在"递减前"用 ttl <= 1 判超时。
//
// RFC 791 p.30：每台路由器处理报文时 TTL 递减 1，减为 0 即丢弃并回
// ICMP Time Exceeded。实现里递减发生在 forwardPacketWithRoute，所以入口
// 判断必须看 ttl <= 1。修复前上游代码判 ttl == 0，TTL=1 的包被减成 0
// 后仍然发往下一跳——超时报文晚一跳、traceroute 归属偏移一跳。
// 该语义与 IPIP 分支（h.TTL() <= 1 后递减内层头）保持一致。
func TestForwardedTTLExpiryAtThisHop(t *testing.T) {
	const (
		srcNIC    = 1
		egressNIC = 2
	)
	srcAddr := tcpip.AddrFrom4([4]byte{10, 1, 1, 1})
	dstAddr := tcpip.AddrFrom4([4]byte{10, 2, 0, 2})
	// 入口 NIC 的本地地址与报文源地址分离：报文源 10.1.1.1 对本栈而言不是
	// 本地地址，超时报文才会真正经 srcNIC 发出而不是本地交付。
	srcNICAddr := tcpip.AddrFrom4([4]byte{10, 9, 9, 1})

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
		AddressWithPrefix: tcpip.AddressWithPrefix{Address: srcNICAddr, PrefixLen: 24},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(src): %v", err)
	}
	if err := s.AddProtocolAddress(egressNIC, tcpip.ProtocolAddress{
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address: tcpip.AddrFrom4([4]byte{10, 2, 0, 1}), PrefixLen: 24,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(egress): %v", err)
	}
	// 回程：超时报文的目的地 10.1.1.1 经 srcNIC 直连前缀发出。
	s.SetRouteTable([]tcpip.Route{
		{Destination: header.IPv4EmptySubnet, NIC: egressNIC},
		{Destination: tcpip.AddressWithPrefix{Address: tcpip.AddrFrom4([4]byte{10, 1, 1, 0}), PrefixLen: 24}.Subnet(), NIC: srcNIC},
	})

	// 只把去往 dstAddr 的流量导向 egress；ICMP 超时报文回 srcAddr 走路由表
	// 的 srcNIC 直连前缀，避免干扰"egress 是否出现转发包"的断言。
	s.SetRouteSelector(func(src, dst tcpip.Address) stack.RouteDecision {
		if dst == dstAddr {
			return stack.RouteDecision{EgressNIC: egressNIC, Cacheable: false}
		}
		return stack.RouteDecision{}
	})

	forward := func(ttl uint8) {
		raw := buildForwardedPacketTTL(srcAddr, dstAddr, ttl)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
		srcEP.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}

	// TTL=1：本节点就是最后一跳，递减后为 0 → 必须丢弃且不上 egress。
	forward(1)
	deadline := time.Now().Add(150 * time.Millisecond)
	var icmpSeen bool
	for time.Now().Before(deadline) {
		if pkt := egressEP.Read(); pkt != nil {
			hdr := header.IPv4(pkt.NetworkHeader().Slice())
			if hdr.DestinationAddress() == dstAddr && hdr.Protocol() != uint8(header.ICMPv4ProtocolNumber) {
				src, dst := hdr.SourceAddress(), hdr.DestinationAddress()
				pkt.DecRef()
				t.Fatalf("TTL=1 的转发包被发出 egress（修复未生效）: src=%s dst=%s", src, dst)
			}
			pkt.DecRef()
		}
		// 必须回 ICMP Time Exceeded（type 11）。
		if pkt := srcEP.Read(); pkt != nil {
			if pkt.NetworkProtocolNumber == ipv4.ProtocolNumber {
				hdr := header.IPv4(pkt.NetworkHeader().Slice())
				if hdr.Protocol() == uint8(header.ICMPv4ProtocolNumber) && len(pkt.TransportHeader().Slice()) >= header.ICMPv4MinimumSize {
					if header.ICMPv4(pkt.TransportHeader().Slice()).Type() == header.ICMPv4TimeExceeded {
						icmpSeen = true
					}
				}
			}
			pkt.DecRef()
		}
		if !icmpSeen {
			time.Sleep(2 * time.Millisecond)
		}
	}
	if !icmpSeen {
		t.Fatal("TTL 耗尽未回 ICMP Time Exceeded")
	}

	// TTL=2：减 1 后为 1，应正常转发，且出口 TTL 恰为 1。
	forward(2)
	deadline = time.Now().Add(2 * time.Second)
	var forwarded header.IPv4
	for time.Now().Before(deadline) {
		pkt := egressEP.Read()
		if pkt == nil {
			time.Sleep(2 * time.Millisecond)
			continue
		}
		if pkt.NetworkProtocolNumber == ipv4.ProtocolNumber && len(pkt.NetworkHeader().Slice()) >= header.IPv4MinimumSize {
			forwarded = header.IPv4(append([]byte(nil), pkt.NetworkHeader().Slice()...))
		}
		pkt.DecRef()
		if forwarded != nil {
			break
		}
	}
	if forwarded == nil {
		t.Fatal("TTL=2 的转发包未出现在 egress")
	}
	if got := forwarded.TTL(); got != 1 {
		t.Fatalf("出口 TTL 应为 1（2-1），实际 %d", got)
	}
}

func buildForwardedPacketTTL(src, dst tcpip.Address, ttl uint8) []byte {
	raw := make([]byte, header.IPv4MinimumSize+16)
	ip := header.IPv4(raw)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(raw)),
		TTL:         ttl,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	for i := header.IPv4MinimumSize; i < len(raw); i++ {
		raw[i] = byte(i)
	}
	return raw
}
