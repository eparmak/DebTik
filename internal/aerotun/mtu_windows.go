//go:build windows

package aerotun

import (
	"fmt"
	"net"
)

func packetHeaderSize(version int) int {
	if version == 3 {
		return secureHeaderSize
	}
	return headerSize
}
func underlayMTU(requested int, remote net.IP) (int, error) {
	return underlayMTUForHeader(requested, remote, headerSize)
}
func underlayMTUForHeader(requested int, remote net.IP, header int) (int, error) {
	_ = remote
	_ = header
	if requested < 576 {
		return 1360, nil
	}
	return requested, nil
}
func (t *TunnelRunner) adjustMTU(remote net.IP, peerMTU int) error {
	_ = remote
	mtu := int(t.effectiveMTU.Load())
	if peerMTU > 0 && peerMTU < mtu {
		mtu = peerMTU
	}
	if mtu < 576 {
		return fmt.Errorf("invalid negotiated MTU")
	}
	t.effectiveMTU.Store(int64(mtu))
	return nil
}
