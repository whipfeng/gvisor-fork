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

// 回归：转发路径在 mesh 内层预算（RouteDecision.InnerMTU/ExplicitMTU）下对
// DF+ID=0 的包分片时，必须先分配唯一 ID。
//
// 场景必须走真实转发入口（InjectInbound → forwardPacketWithRoute →
// writePacketPostRouting(headerIncluded=true)）。本地 UDP 写路径会由
// addIPHeader 先分配 ID，覆盖不到本缺陷。
//
// RFC 6864 §4.3：DF 发送端合法地留 ID=0（原子数据包无唯一性要求）。清 DF
// 分片后数据包变为非原子，重组以 (src,dst,proto,ID) 为键——保留 ID=0 会让
// 同一流的所有在途数据包共享一个重组键，连续大包的碎片互相串包，
// bulk 吞吐崩塌（2026-12-02 edge-c 2 跳 34KB/s 事故根因）。
func TestForwardedDFFragmentsGetUniqueIDs(t *testing.T) {
	const (
		srcNIC      = 1
		egressNIC   = 2
		explicitMTU = 1109
		payloadSize = 1400
	)
	srcAddr := tcpip.AddrFrom4([4]byte{10, 1, 1, 1})
	dstAddr := tcpip.AddrFrom4([4]byte{10, 2, 0, 2})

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
		Protocol: ipv4.ProtocolNumber,
		AddressWithPrefix: tcpip.AddressWithPrefix{
			Address: tcpip.AddrFrom4([4]byte{10, 2, 0, 1}), PrefixLen: 24,
		},
	}, stack.AddressProperties{}); err != nil {
		t.Fatalf("AddProtocolAddress(egress): %v", err)
	}

	s.SetRouteSelector(func(src, dst tcpip.Address) stack.RouteDecision {
		return stack.RouteDecision{EgressNIC: egressNIC, MeshEgress: true, InnerMTU: explicitMTU, Cacheable: false}
	})

	for i := 0; i < 2; i++ {
		raw := buildForwardedDFPacket(srcAddr, dstAddr, payloadSize)
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(raw)})
		srcEP.InjectInbound(ipv4.ProtocolNumber, pkt)
		pkt.DecRef()
	}

	var frags []header.IPv4
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && len(frags) < 4 {
		pkt := egressEP.Read()
		if pkt == nil {
			time.Sleep(2 * time.Millisecond)
			continue
		}
		if pkt.NetworkProtocolNumber == ipv4.ProtocolNumber && len(pkt.NetworkHeader().Slice()) >= header.IPv4MinimumSize {
			frags = append(frags, header.IPv4(append([]byte(nil), pkt.NetworkHeader().Slice()...)))
		}
		pkt.DecRef()
	}
	if len(frags) < 4 {
		t.Fatalf("期望至少 4 个分片（2 包 × ≥2 片），得到 %d", len(frags))
	}

	// 按 ID 分组：一组 = 一个数据包。组数必须等于数据包数（2），且每组恰好
	// 一个首片（offset=0, More=1）与一个末片（offset>0, More=0）。
	// 修复前：两个数据包共享 ID=0 → 单组 4 个分片、两个"首片" → 此处失败。
	groups := map[uint16][]header.IPv4{}
	for i, f := range frags {
		if f.ID() == 0 {
			t.Fatalf("分片 %d 的 ID 为 0（修复未生效）", i)
		}
		groups[f.ID()] = append(groups[f.ID()], f)
	}
	if len(groups) != 2 {
		t.Fatalf("两个数据包应有 2 个不同的重组键，得 %d 个: %v", len(groups), ids2keys(groups))
	}
	for id, fs := range groups {
		if len(fs) != 2 {
			t.Fatalf("ID %d 应恰有 2 个分片（一个数据包的两片），得 %d", id, len(fs))
		}
		firsts, lasts := 0, 0
		for _, f := range fs {
			more := f.Flags()&header.IPv4FlagMoreFragments != 0
			off := f.FragmentOffset()
			if more && off == 0 {
				firsts++
			} else if !more && off > 0 {
				lasts++
			}
		}
		if firsts != 1 || lasts != 1 {
			t.Fatalf("ID %d 的分片形态异常: firsts=%d lasts=%d（碎片串包症状）", id, firsts, lasts)
		}
	}
}

// buildForwardedDFPacket 构造一个转发节点收到的报文：DF=1、ID=0、整包 1420
// （20 头 + 1400 载荷），正是源端 TUN（1400）发出的满尺寸段在路径窄化时的形态。
func buildForwardedDFPacket(src, dst tcpip.Address, payloadSize int) []byte {
	raw := make([]byte, header.IPv4MinimumSize+payloadSize)
	ip := header.IPv4(raw)
	ip.Encode(&header.IPv4Fields{
		TotalLength: uint16(len(raw)),
		TTL:         64,
		Protocol:    uint8(header.UDPProtocolNumber),
		SrcAddr:     src,
		DstAddr:     dst,
		Flags:       header.IPv4FlagDontFragment,
		ID:          0,
	})
	ip.SetChecksum(^ip.CalculateChecksum())
	for i := header.IPv4MinimumSize; i < len(raw); i++ {
		raw[i] = byte(i)
	}
	return raw
}

func ids2keys(groups map[uint16][]header.IPv4) []uint16 {
	out := make([]uint16, 0, len(groups))
	for id := range groups {
		out = append(out, id)
	}
	return out
}
