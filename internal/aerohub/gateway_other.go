//go:build !linux

package aerohub

import "fmt"

func ensureGatewayInterface(string, string) error {
	return fmt.Errorf("the AeroHUB gateway interface is supported on Linux routers only")
}

func removeGatewayInterface() error { return nil }
