//go:build windows

package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	"io"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"debtik/internal/aerohub"
	"debtik/internal/aerotun"
	"github.com/getlantern/systray"
)

const configName = "profile.json"

type app struct {
	mu                                      sync.Mutex
	profile                                 aerohub.ClientProfile
	configPath, logPath                     string
	runner                                  *aerotun.TunnelRunner
	stop                                    chan struct{}
	done                                    chan struct{}
	status                                  string
	connectItem, disconnectItem, statusItem *systray.MenuItem
}

func main() {
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "AeroHUB")
	_ = os.MkdirAll(dir, 0700)
	a := &app{configPath: filepath.Join(dir, configName), logPath: filepath.Join(dir, "client.log"), status: "Not connected"}
	if f, err := os.OpenFile(a.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); err == nil {
		log.SetOutput(f)
		defer f.Close()
	}
	if b, err := os.ReadFile(a.configPath); err == nil {
		_ = json.Unmarshal(b, &a.profile)
	}
	systray.Run(a.onReady, a.onExit)
}

func (a *app) onReady() {
	icon := appIcon()
	systray.SetTemplateIcon(icon, icon)
	systray.SetTitle("AeroHUB")
	systray.SetTooltip("AeroHUB — " + a.status)
	a.statusItem = systray.AddMenuItem(a.status, "Current connection status")
	a.statusItem.Disable()
	importItem := systray.AddMenuItem("Import client profile…", "Choose an AeroHUB profile JSON file")
	a.connectItem = systray.AddMenuItem("Connect", "Start the encrypted AeroTUN v3 tunnel")
	a.disconnectItem = systray.AddMenuItem("Disconnect", "Stop the tunnel and restore routes/DNS")
	systray.AddSeparator()
	folderItem := systray.AddMenuItem("Open profile folder", "Open the folder containing the client profile and logs")
	quitItem := systray.AddMenuItem("Exit", "Disconnect and close AeroHUB")
	a.refreshMenu()
	go func() {
		for {
			select {
			case <-importItem.ClickedCh:
				if path, err := chooseProfile(); err == nil && path != "" {
					if err = a.importProfile(path); err != nil {
						a.notifyError(err)
					} else {
						a.setStatus("Profile imported")
					}
				}
			case <-a.connectItem.ClickedCh:
				if err := a.connect(); err != nil {
					a.notifyError(err)
				}
			case <-a.disconnectItem.ClickedCh:
				a.disconnect()
				a.setStatus("Disconnected")
			case <-folderItem.ClickedCh:
				_ = exec.Command("explorer.exe", filepath.Dir(a.configPath)).Start()
			case <-quitItem.ClickedCh:
				a.disconnect()
				systray.Quit()
				return
			}
		}
	}()
}
func (a *app) onExit() { a.disconnect() }
func (a *app) refreshMenu() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.statusItem != nil {
		a.statusItem.SetTitle(a.status)
	}
	if a.connectItem != nil {
		if a.runner != nil || a.stop != nil {
			a.connectItem.Disable()
		} else if a.profile.Endpoint == "" {
			a.connectItem.Disable()
		} else {
			a.connectItem.Enable()
		}
	}
	if a.disconnectItem != nil {
		if a.runner == nil {
			a.disconnectItem.Disable()
		} else {
			a.disconnectItem.Enable()
		}
	}
	systray.SetTooltip("AeroHUB — " + a.status)
}
func (a *app) setStatus(s string) {
	a.mu.Lock()
	a.status = s
	a.mu.Unlock()
	a.refreshMenu()
	log.Print(s)
}
func (a *app) importProfile(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var p aerohub.ClientProfile
	if err = json.Unmarshal(b, &p); err != nil {
		return fmt.Errorf("invalid AeroHUB profile: %w", err)
	}
	if p.Protocol != 3 || p.Endpoint == "" || p.LocalAddress == "" || p.PeerAddress == "" || p.PrivateKey == "" || p.PeerPublicKey == "" || p.PSK == "" || p.Interface == "" {
		return errors.New("profile is missing required AeroTUN v3 fields")
	}
	if p.ControlURL != "" && p.ClientToken == "" {
		return errors.New("profile has no control-plane token; download a fresh profile from the hub")
	}
	a.mu.Lock()
	connected := a.stop != nil
	a.mu.Unlock()
	if connected {
		a.disconnect()
	}
	if err = os.WriteFile(a.configPath, b, 0600); err != nil {
		return err
	}
	a.mu.Lock()
	a.profile = p
	a.mu.Unlock()
	a.refreshMenu()
	return nil
}
func (a *app) connect() error {
	a.mu.Lock()
	if a.runner != nil || a.stop != nil {
		a.mu.Unlock()
		return nil
	}
	p := a.profile
	if p.Endpoint == "" {
		a.mu.Unlock()
		return errors.New("import a client profile first")
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	a.stop = stop
	a.done = done
	a.mu.Unlock()
	go a.connectionLoop(p, stop, done)
	select {
	case <-time.After(25 * time.Millisecond):
		return nil
	case <-done:
		return errors.New("connection worker stopped unexpectedly")
	}
}
func (a *app) connectionLoop(p aerohub.ClientProfile, stop <-chan struct{}, done chan<- struct{}) {
	defer close(done)
	defer func() {
		a.mu.Lock()
		if a.stop == stop {
			a.stop = nil
			a.done = nil
		}
		a.runner = nil
		a.mu.Unlock()
		a.refreshMenu()
	}()
	for {
		runner, err := startTunnel(p)
		if err != nil {
			a.setStatus("Connection error: " + err.Error())
			return
		}
		a.mu.Lock()
		a.runner = runner
		a.profile = p
		a.mu.Unlock()
		a.refreshMenu()
		a.setStatus("Connecting to " + p.Endpoint)
		poll := time.NewTicker(20 * time.Second)
		statusPoll := time.NewTicker(time.Second)
		connected := false
		restart := false
		for !restart {
			select {
			case <-stop:
				poll.Stop()
				statusPoll.Stop()
				runner.Stop()
				a.mu.Lock()
				if a.runner == runner {
					a.runner = nil
				}
				a.mu.Unlock()
				a.refreshMenu()
				return
			case <-statusPoll.C:
				nowConnected := runner.GetTelemetry().Connected
				if nowConnected != connected {
					connected = nowConnected
					if connected {
						a.setStatus("Connected to " + p.Endpoint)
					} else {
						a.setStatus("Reconnecting to " + p.Endpoint)
					}
				}
			case <-poll.C:
				updated, err := fetchProfile(p)
				if err != nil {
					if errors.Is(err, errRevoked) {
						poll.Stop()
						statusPoll.Stop()
						runner.Stop()
						a.setStatus("Access revoked by hub")
						return
					}
					log.Printf("control sync failed: %v", err)
					continue
				}
				if updated.Revision != p.Revision {
					updated.ClientToken = p.ClientToken
					if err = saveProfile(a.configPath, updated); err != nil {
						log.Printf("save profile update: %v", err)
					}
					poll.Stop()
					statusPoll.Stop()
					runner.Stop()
					p = updated
					a.setStatus("Applying pushed routes/DNS")
					restart = true
				}
			}
		}
	}
}

var errRevoked = errors.New("AeroHUB access revoked")

func fetchProfile(p aerohub.ClientProfile) (aerohub.ClientProfile, error) {
	var updated aerohub.ClientProfile
	if p.ControlURL == "" || p.ClientToken == "" {
		return updated, errors.New("remote policy sync is not configured")
	}
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, strings.TrimRight(p.ControlURL, "/")+"/api/vpn/aerohub/client/config", nil)
	if err != nil {
		return updated, err
	}
	req.Header.Set("Authorization", "Bearer "+p.ClientToken)
	client := &http.Client{Timeout: 10 * time.Second}
	res, err := client.Do(req)
	if err != nil {
		return updated, err
	}
	defer res.Body.Close()
	if res.StatusCode == http.StatusUnauthorized || res.StatusCode == http.StatusForbidden {
		return updated, errRevoked
	}
	if res.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(res.Body, 1024))
		return updated, fmt.Errorf("hub policy endpoint returned %s: %s", res.Status, strings.TrimSpace(string(body)))
	}
	if err = json.NewDecoder(io.LimitReader(res.Body, 64*1024)).Decode(&updated); err != nil {
		return updated, err
	}
	if updated.Revision < p.Revision {
		return updated, errors.New("hub policy revision moved backwards")
	}
	updated.ClientToken = p.ClientToken
	return updated, nil
}
func startTunnel(p aerohub.ClientProfile) (*aerotun.TunnelRunner, error) {
	peer := p.PeerAddress
	if !strings.Contains(peer, "/") {
		peer += "/32"
	}
	allowed := []string{peer}
	routes := make([]string, 0, len(p.PushRoutes))
	defaultRoute := false
	for _, r := range p.PushRoutes {
		if r == "0.0.0.0/0" {
			defaultRoute = true
			continue
		}
		routes = append(routes, r)
	}
	cfg := aerotun.TunnelInstance{ID: "aerohub-client", Name: p.Interface, Mode: "client", ListenPort: 0, RemoteEndpoint: p.Endpoint, LocalAddress: p.LocalAddress, PeerAddress: p.PeerAddress, PrivateKey: p.PrivateKey, PublicKey: p.PublicKey, PeerPublicKey: p.PeerPublicKey, PSK: p.PSK, Protocol: p.Protocol, AllowedIPs: allowed, PushedRoutes: routes, PushedDNS: p.PushDNS, MTU: p.MTU, DefaultRoute: defaultRoute, Compression: false}
	runner, err := aerotun.NewTunnelRunner(cfg)
	if err != nil {
		return nil, err
	}
	if err = runner.Start(); err != nil {
		runner.Stop()
		return nil, err
	}
	return runner, nil
}
func (a *app) disconnect() {
	a.mu.Lock()
	stop, done := a.stop, a.done
	if stop != nil {
		close(stop)
		a.stop = nil
	}
	a.mu.Unlock()
	if stop != nil && done != nil {
		<-done
	}
	a.clearRunner()
	a.refreshMenu()
}
func (a *app) clearRunner() { a.mu.Lock(); a.runner = nil; a.mu.Unlock(); a.refreshMenu() }
func (a *app) notifyError(err error) {
	log.Printf("ERROR: %v", err)
	a.setStatus("Error — see client.log")
	script := "Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.MessageBox]::Show(" + psq(err.Error()) + ", 'AeroHUB', 'OK', 'Error') | Out-Null"
	_ = exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-Command", script).Start()
}
func psq(s string) string  { return "'" + strings.ReplaceAll(s, "'", "''") + "'" }
func (a *app) onExitNoop() {}
func chooseProfile() (string, error) {
	script := "Add-Type -AssemblyName System.Windows.Forms; $d=New-Object System.Windows.Forms.OpenFileDialog; $d.Filter='AeroHUB profile (*.json)|*.json|All files (*.*)|*.*'; if($d.ShowDialog() -eq 'OK'){Write-Output $d.FileName}"
	out, err := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-Command", script).Output()
	return strings.TrimSpace(string(out)), err
}
func saveProfile(path string, p aerohub.ClientProfile) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}
func appIcon() []byte {
	img := image.NewRGBA(image.Rect(0, 0, 32, 32))
	for y := 0; y < 32; y++ {
		for x := 0; x < 32; x++ {
			dx, dy := x-16, y-16
			if dx*dx+dy*dy < 220 {
				img.Set(x, y, color.RGBA{R: 99, G: 102, B: 241, A: 255})
			}
			if dx*dx+dy*dy < 70 {
				img.Set(x, y, color.RGBA{R: 255, G: 255, B: 255, A: 255})
			}
		}
	}
	var dib bytes.Buffer
	_ = binary.Write(&dib, binary.LittleEndian, uint32(40))
	_ = binary.Write(&dib, binary.LittleEndian, int32(32))
	_ = binary.Write(&dib, binary.LittleEndian, int32(64)) // XOR bitmap plus AND mask
	_ = binary.Write(&dib, binary.LittleEndian, uint16(1))
	_ = binary.Write(&dib, binary.LittleEndian, uint16(32))
	_ = binary.Write(&dib, binary.LittleEndian, uint32(0))
	_ = binary.Write(&dib, binary.LittleEndian, uint32(0))
	_ = binary.Write(&dib, binary.LittleEndian, int32(0))
	_ = binary.Write(&dib, binary.LittleEndian, int32(0))
	_ = binary.Write(&dib, binary.LittleEndian, uint32(0))
	_ = binary.Write(&dib, binary.LittleEndian, uint32(0))
	for y := 31; y >= 0; y-- {
		for x := 0; x < 32; x++ {
			r, g, b, a := img.At(x, y).RGBA()
			dib.Write([]byte{byte(b >> 8), byte(g >> 8), byte(r >> 8), byte(a >> 8)})
		}
	}
	dib.Write(make([]byte, 4*32)) // 1-bit transparency mask, fully opaque
	var ico bytes.Buffer
	_ = binary.Write(&ico, binary.LittleEndian, uint16(0))
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1))
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1))
	ico.Write([]byte{32, 32, 0, 0})
	_ = binary.Write(&ico, binary.LittleEndian, uint16(1))
	_ = binary.Write(&ico, binary.LittleEndian, uint16(32))
	_ = binary.Write(&ico, binary.LittleEndian, uint32(dib.Len()))
	_ = binary.Write(&ico, binary.LittleEndian, uint32(22))
	ico.Write(dib.Bytes())
	return ico.Bytes()
}
