//go:build !windows

package main

import "fmt"

func main() { fmt.Println("AeroHUB Client is a Windows application; build with GOOS=windows GOARCH=amd64.") }
