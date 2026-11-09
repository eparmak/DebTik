//go:build windows

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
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
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"debtik/internal/aerohub"
	"debtik/internal/aerotun"
	"github.com/getlantern/systray"
	"golang.org/x/sys/windows"
)

const configName = "profile.json"

type savedProfile struct {
	path, label string
	item        *systray.MenuItem
}

type app struct {
	mu                                      sync.Mutex
	profile                                 aerohub.ClientProfile
	configDir, profileDir, activePath       string
	logPath                                 string
	runner                                  *aerotun.TunnelRunner
	stop                                    chan struct{}
	done                                    chan struct{}
	status                                  string
	connected                               bool
	connectItem, disconnectItem, statusItem *systray.MenuItem
	profileMenu                             *systray.MenuItem
	profiles                                []savedProfile
	autoConnect                             bool
}

func main() {
	base, err := os.UserConfigDir()
	if err != nil {
		base = os.TempDir()
	}
	dir := filepath.Join(base, "AeroHUB")
	autoConnect := false
	for i := 1; i < len(os.Args); i++ {
		switch os.Args[i] {
		case "--elevated-connect":
			autoConnect = true
		case "--config-dir":
			if i+1 < len(os.Args) {
				i++
				dir = os.Args[i]
			}
		}
	}
	_ = os.MkdirAll(dir, 0700)
	a := &app{configDir: dir, profileDir: filepath.Join(dir, "profiles"), logPath: filepath.Join(dir, "client.log"), status: "Not connected", autoConnect: autoConnect}
	if f, err := os.OpenFile(a.logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600); err == nil {
		log.SetOutput(f)
		defer f.Close()
	}
	if err := a.loadProfiles(); err != nil {
		log.Printf("load saved profiles: %v", err)
	}
	systray.Run(a.onReady, a.onExit)
}

func (a *app) onReady() {
	icon := appIcon(false)
	systray.SetTemplateIcon(icon, icon)
	systray.SetTitle("AeroHUB")
	systray.SetTooltip("AeroHUB — " + a.status)
	a.statusItem = systray.AddMenuItem(a.status, "Current connection status")
	a.statusItem.Disable()
	importItem := systray.AddMenuItem("Import client profile…", "Choose an AeroHUB profile JSON file")
	a.profileMenu = systray.AddMenuItem("Profiles", "Select the active AeroHUB client profile")
	a.refreshProfilesMenu()
	a.connectItem = systray.AddMenuItem("Connect", "Start the encrypted AeroTUN v3 tunnel")
	a.disconnectItem = systray.AddMenuItem("Disconnect", "Stop the tunnel and restore routes/DNS")
	systray.AddSeparator()
	folderItem := systray.AddMenuItem("Open profile folder", "Open the folder containing saved profiles and logs")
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
			case <-a.profileMenu.ClickedCh:
				// The parent item only opens the profile submenu.
			case <-a.connectItem.ClickedCh:
				if err := a.connect(); err != nil {
					a.notifyError(err)
				}
			case <-a.disconnectItem.ClickedCh:
				a.disconnect()
				a.setStatus("Disconnected")
			case <-folderItem.ClickedCh:
				_ = exec.Command("explorer.exe", a.configDir).Start()
			case <-quitItem.ClickedCh:
				a.disconnect()
				systray.Quit()
				return
			}
		}
	}()
	for i := range a.profiles {
		entry := a.profiles[i]
		go func() {
			for range entry.item.ClickedCh {
				if err := a.selectProfile(entry.path); err != nil {
					a.notifyError(err)
				}
			}
		}()
	}
	if a.autoConnect {
		go func() {
			if err := a.connect(); err != nil {
				a.notifyError(err)
			}
		}()
	}
}
func (a *app) onExit() { a.disconnect() }
func (a *app) refreshMenu() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.statusItem != nil {
		a.statusItem.SetTitle(a.status)
	}
	systray.SetIcon(appIcon(a.connected))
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
	prev := a.status
	a.status = s
	a.connected = strings.HasPrefix(s, "Connected to ")
	a.mu.Unlock()
	a.refreshMenu()
	log.Print(s)

	if s != prev && s != "Not connected" {
		isErr := strings.HasPrefix(s, "Error") ||
			strings.HasPrefix(s, "Connection error") ||
			strings.Contains(s, "revoked") ||
			strings.Contains(s, "failed")
		title := "AeroHUB"
		if isErr {
			title = "AeroHUB Error"
		}
		showBalloon(title, s, isErr)
	}
}

func (a *app) profilePath(p aerohub.ClientProfile) string {
	_ = os.MkdirAll(a.profileDir, 0700)
	name := strings.ToLower(strings.TrimSpace(p.Name))
	var slug strings.Builder
	for _, r := range name {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			slug.WriteRune(r)
		} else if slug.Len() > 0 && !strings.HasSuffix(slug.String(), "-") {
			slug.WriteByte('-')
		}
		if slug.Len() >= 32 {
			break
		}
	}
	base := strings.Trim(slug.String(), "-_")
	if base == "" {
		base = "client"
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%d", p.Endpoint, p.ListenPort)))
	return filepath.Join(a.profileDir, fmt.Sprintf("%s-%s.json", base, hex.EncodeToString(sum[:4])))
}

func (a *app) loadProfiles() error {
	if err := os.MkdirAll(a.profileDir, 0700); err != nil {
		return err
	}
	// Migrate the single-profile layout used by older AeroHUB client builds.
	legacyPath := filepath.Join(a.configDir, configName)
	if data, err := os.ReadFile(legacyPath); err == nil {
		var legacy aerohub.ClientProfile
		if json.Unmarshal(data, &legacy) == nil && legacy.Endpoint != "" {
			if err := saveProfile(a.profilePath(legacy), legacy); err != nil {
				log.Printf("migrate legacy profile: %v", err)
			}
		}
	}
	paths, err := filepath.Glob(filepath.Join(a.profileDir, "*.json"))
	if err != nil {
		return err
	}
	sort.Strings(paths)
	activeBytes, _ := os.ReadFile(filepath.Join(a.configDir, "active-profile.txt"))
	activeName := strings.TrimSpace(string(activeBytes))
	for _, path := range paths {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			log.Printf("read saved profile %s: %v", filepath.Base(path), readErr)
			continue
		}
		var profile aerohub.ClientProfile
		if json.Unmarshal(data, &profile) != nil || profile.Endpoint == "" {
			log.Printf("skip invalid saved profile %s", filepath.Base(path))
			continue
		}
		label := profile.Name
		if label == "" {
			label = filepath.Base(path)
		}
		a.profiles = append(a.profiles, savedProfile{path: path, label: label + " — " + profile.Endpoint})
		if filepath.Base(path) == activeName || a.activePath == "" {
			a.activePath = path
			a.profile = profile
		}
	}
	return nil
}

func (a *app) refreshProfilesMenu() {
	if a.profileMenu == nil {
		return
	}
	a.mu.Lock()
	active := a.activePath
	for i := range a.profiles {
		if a.profiles[i].item == nil {
			entry := &a.profiles[i]
			entry.item = a.profileMenu.AddSubMenuItemCheckbox(entry.label, "Use this saved AeroHUB profile", entry.path == active)
			item, path := entry.item, entry.path
			go func() {
				for range item.ClickedCh {
					if err := a.selectProfile(path); err != nil {
						a.notifyError(err)
					}
				}
			}()
		} else if a.profiles[i].path == active {
			a.profiles[i].item.Check()
		} else {
			a.profiles[i].item.Uncheck()
		}
	}
	a.mu.Unlock()
}

func (a *app) addProfileOption(path string, p aerohub.ClientProfile) {
	label := p.Name
	if label == "" {
		label = filepath.Base(path)
	}
	label += " — " + p.Endpoint
	a.mu.Lock()
	for i := range a.profiles {
		if a.profiles[i].path == path {
			a.profiles[i].label = label
			a.mu.Unlock()
			a.refreshProfilesMenu()
			return
		}
	}
	a.profiles = append(a.profiles, savedProfile{path: path, label: label})
	a.mu.Unlock()
	a.refreshProfilesMenu()
}

func (a *app) selectProfile(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	p, err := decodeClientProfile(data)
	if err != nil {
		return fmt.Errorf("invalid saved AeroHUB profile: %w", err)
	}
	if err = validateClientProfile(p); err != nil {
		return err
	}
	a.mu.Lock()
	connected := a.stop != nil
	currentPath := a.activePath
	a.mu.Unlock()
	if currentPath == path {
		a.refreshProfilesMenu()
		return nil
	}
	if connected && currentPath != path {
		a.disconnect()
	}
	if err = os.WriteFile(filepath.Join(a.configDir, "active-profile.txt"), []byte(filepath.Base(path)), 0600); err != nil {
		return err
	}
	a.mu.Lock()
	a.profile = p
	a.activePath = path
	a.mu.Unlock()
	a.refreshProfilesMenu()
	a.setStatus("Selected profile: " + p.Name)
	return nil
}

func (a *app) importProfile(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	p, err := decodeClientProfile(b)
	if err != nil {
		return fmt.Errorf("invalid AeroHUB profile: %w", err)
	}
	if err = validateClientProfile(p); err != nil {
		return err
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
	managedPath := a.profilePath(p)
	if err = saveProfile(managedPath, p); err != nil {
		return err
	}
	if err = a.selectProfile(managedPath); err != nil {
		return err
	}
	a.mu.Lock()
	a.profile = p
	a.activePath = managedPath
	a.mu.Unlock()
	a.addProfileOption(managedPath, p)
	return nil
}

func decodeClientProfile(data []byte) (aerohub.ClientProfile, error) {
	var p aerohub.ClientProfile
	if err := json.Unmarshal(data, &p); err != nil {
		return p, err
	}
	// Accept both the downloadable profile object and the API's create-client
	// response envelope, which wraps that object under "profile".
	if p.Endpoint == "" {
		var envelope struct {
			Profile json.RawMessage `json:"profile"`
		}
		if err := json.Unmarshal(data, &envelope); err != nil {
			return p, err
		}
		if len(envelope.Profile) > 0 && string(envelope.Profile) != "null" {
			if err := json.Unmarshal(envelope.Profile, &p); err != nil {
				return p, fmt.Errorf("invalid profile object in response: %w", err)
			}
		}
	}
	return p, nil
}

func validateClientProfile(p aerohub.ClientProfile) error {
	if p.Protocol != 3 {
		return fmt.Errorf("unsupported or missing protocol_version %d; this client requires AeroTUN v3", p.Protocol)
	}
	for _, field := range []struct{ name, value string }{
		{"endpoint", p.Endpoint}, {"local_address", p.LocalAddress}, {"peer_address", p.PeerAddress},
		{"private_key", p.PrivateKey}, {"peer_public_key", p.PeerPublicKey}, {"psk", p.PSK}, {"interface", p.Interface},
	} {
		if strings.TrimSpace(field.value) == "" {
			return fmt.Errorf("profile is missing required field %q", field.name)
		}
	}
	return nil
}

func (a *app) connect() error {
	token, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("check Windows administrator status: %w", err)
	}
	elevated := token.IsElevated()
	token.Close()
	if !elevated {
		if err := relaunchElevated(a.configDir); err != nil {
			return fmt.Errorf("Administrator permission is required to create the Wintun adapter: %w", err)
		}
		systray.Quit()
		return nil
	}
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
	dnsCacheFlushed := false
	for {
		runner, err := startTunnel(p)
		if err != nil {
			if strings.Contains(strings.ToLower(err.Error()), "resolve remote endpoint") {
				if !dnsCacheFlushed {
					dnsCacheFlushed = true
					flushCmd := exec.Command("ipconfig.exe", "/flushdns")
					flushCmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: 0x08000000}
					if out, flushErr := flushCmd.CombinedOutput(); flushErr != nil {
						log.Printf("flush Windows DNS cache failed: %s: %v", strings.TrimSpace(string(out)), flushErr)
					} else {
						log.Print("Windows DNS cache flushed after endpoint lookup failure")
					}
				}
				a.setStatus("DNS lookup failed; retrying in 10 seconds")
				timer := time.NewTimer(10 * time.Second)
				select {
				case <-stop:
					timer.Stop()
					a.setStatus("Disconnected")
					return
				case <-timer.C:
					continue
				}
			}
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
					a.mu.Lock()
					profilePath := a.activePath
					a.mu.Unlock()
					if err = saveProfile(profilePath, updated); err != nil {
						log.Printf("save profile update: %v", err)
					}
					poll.Stop()
					statusPoll.Stop()
					runner.Stop()
					p = updated
					a.mu.Lock()
					a.profile = updated
					a.mu.Unlock()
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
	tlsConfig, err := controlTLSConfig(p)
	if err != nil {
		return updated, err
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	defer transport.CloseIdleConnections()
	client := &http.Client{Timeout: 10 * time.Second, Transport: transport}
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

func controlTLSConfig(p aerohub.ClientProfile) (*tls.Config, error) {
	cfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		// Some HTTPS frontends in the field request one TLS renegotiation
		// after receiving the request. Go disables renegotiation by default,
		// which leaves the control sync waiting for response headers until its
		// timeout. Limit compatibility to one server-initiated renegotiation.
		Renegotiation: tls.RenegotiateOnceAsClient,
	}
	if p.IgnoreTLSVerify {
		// This deliberately disables server identity verification only when the
		// administrator explicitly enabled the option in the AeroHUB profile.
		cfg.InsecureSkipVerify = true
		return cfg, nil
	}
	if p.TLSCAName == "" && p.TLSCAPEM == "" {
		return cfg, nil
	}
	if p.TLSCAPEM == "" {
		return nil, fmt.Errorf("profile selects CA %q but does not include its certificate; download the profile again", p.TLSCAName)
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if !roots.AppendCertsFromPEM([]byte(p.TLSCAPEM)) {
		return nil, fmt.Errorf("profile CA %q contains no valid PEM certificate", p.TLSCAName)
	}
	cfg.RootCAs = roots
	return cfg, nil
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
		allowed = append(allowed, r)
		if r == "0.0.0.0/0" {
			defaultRoute = true
			continue
		}
		routes = append(routes, r)
	}
	cfg := aerotun.TunnelInstance{ID: "aerohub-client", Name: p.Interface, Mode: "client", ListenPort: 0, RemoteEndpoint: p.Endpoint, LocalAddress: p.LocalAddress, PeerAddress: p.PeerAddress, RouteGateway: p.GatewayIP, PrivateKey: p.PrivateKey, PublicKey: p.PublicKey, PeerPublicKey: p.PeerPublicKey, PSK: p.PSK, Protocol: p.Protocol, AllowedIPs: allowed, PushedRoutes: routes, PushedDNS: p.PushDNS, MTU: p.MTU, DefaultRoute: defaultRoute, Compression: false}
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

var (
	u32                       = windows.NewLazySystemDLL("user32.dll")
	pFindWindowEx             = u32.NewProc("FindWindowExW")
	pGetWindowThreadProcessId = u32.NewProc("GetWindowThreadProcessId")
	s32                       = windows.NewLazySystemDLL("shell32.dll")
	pShellNotifyIcon          = s32.NewProc("Shell_NotifyIconW")
)

type notifyIconData struct {
	Size                       uint32
	Wnd                        windows.Handle
	ID, Flags, CallbackMessage uint32
	Icon                       windows.Handle
	Tip                        [128]uint16
	State, StateMask           uint32
	Info                       [256]uint16
	Timeout, Version           uint32
	InfoTitle                  [64]uint16
	InfoFlags                  uint32
	GuidItem                   windows.GUID
	BalloonIcon                windows.Handle
}

func findTrayWindow() windows.Handle {
	classNamePtr, _ := windows.UTF16PtrFromString("SystrayClass")
	myPID := uint32(os.Getpid())
	var hwnd uintptr
	for {
		hwnd, _, _ = pFindWindowEx.Call(0, hwnd, uintptr(unsafe.Pointer(classNamePtr)), 0)
		if hwnd == 0 {
			break
		}
		var pid uint32
		pGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if pid == myPID {
			return windows.Handle(hwnd)
		}
	}
	return 0
}

func showBalloon(title, text string, isError bool) {
	hwnd := findTrayWindow()
	if hwnd == 0 {
		return
	}
	var nid notifyIconData
	nid.Size = uint32(unsafe.Sizeof(nid))
	nid.Wnd = hwnd
	nid.ID = 100
	nid.Flags = 0x00000010 // NIF_INFO

	titleRunes := []rune(title)
	if len(titleRunes) > 60 {
		titleRunes = append(titleRunes[:57], '.', '.', '.')
	}
	textRunes := []rune(text)
	if len(textRunes) > 250 {
		textRunes = append(textRunes[:247], '.', '.', '.')
	}

	copyUTF16(nid.InfoTitle[:], string(titleRunes))
	copyUTF16(nid.Info[:], string(textRunes))
	if isError {
		nid.InfoFlags = 0x00000003 // NIIF_ERROR
	} else {
		nid.InfoFlags = 0x00000001 // NIIF_INFO
	}
	nid.Timeout = 3000

	const NIM_MODIFY = 0x00000001
	pShellNotifyIcon.Call(uintptr(NIM_MODIFY), uintptr(unsafe.Pointer(&nid)))
}

func copyUTF16(dst []uint16, src string) {
	u := windows.StringToUTF16(src)
	copy(dst, u)
}

func (a *app) notifyError(err error) {
	log.Printf("ERROR: %v", err)
	a.setStatus("Error: " + err.Error())
}
func (a *app) onExitNoop() {}

func relaunchElevated(configDir string) error {
	executable, err := os.Executable()
	if err != nil {
		return err
	}
	verb, err := windows.UTF16PtrFromString("runas")
	if err != nil {
		return err
	}
	file, err := windows.UTF16PtrFromString(executable)
	if err != nil {
		return err
	}
	args, err := windows.UTF16PtrFromString(windows.ComposeCommandLine([]string{"--elevated-connect", "--config-dir", configDir}))
	if err != nil {
		return err
	}
	workDir, err := windows.UTF16PtrFromString(filepath.Dir(executable))
	if err != nil {
		return err
	}
	return windows.ShellExecute(0, verb, file, args, workDir, windows.SW_SHOWNORMAL)
}

func chooseProfile() (string, error) {
	script := "Add-Type -AssemblyName System.Windows.Forms; $d=New-Object System.Windows.Forms.OpenFileDialog; $d.Filter='AeroHUB profile (*.json)|*.json|All files (*.*)|*.*'; if($d.ShowDialog() -eq 'OK'){Write-Output $d.FileName}"
	cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-STA", "-Command", script)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: 0x08000000,
	}
	out, err := cmd.Output()
	return strings.TrimSpace(string(out)), err
}
func saveProfile(path string, p aerohub.ClientProfile) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0600)
}
func appIcon(connected bool) []byte {
	img := image.NewRGBA(image.Rect(0, 0, 32, 32))
	base := color.RGBA{R: 99, G: 102, B: 241, A: 255}
	if connected {
		base = color.RGBA{R: 34, G: 197, B: 94, A: 255}
	}
	for y := 0; y < 32; y++ {
		for x := 0; x < 32; x++ {
			dx, dy := x-16, y-16
			if dx*dx+dy*dy < 220 {
				img.Set(x, y, base)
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
