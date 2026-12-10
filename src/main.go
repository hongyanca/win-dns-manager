package main

import (
	"context"
	"fmt"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"dns-splitter/asset"
	"github.com/egoist/mygo"
	"github.com/egoist/mygo/style"
	"github.com/egoist/mygo/ui"
)

type rule struct {
	domain, resolver, protocol, publicIP string
	active                               bool
}

var deleteIcon = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 6h18M8 6V4h8v2M5 6l1 14h12l1-14M10 10v6M14 10v6"/></svg>`))
var moonIcon = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20.9 13A9 9 0 0 1 11 3.1 9 9 0 1 0 20.9 13Z"/></svg>`))
var sunIcon = ui.MustParseSVG([]byte(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.42 1.42M17.65 17.65l1.42 1.42M2 12h2M20 12h2M4.93 19.07l1.42-1.42M17.65 6.35l1.42-1.42"/></svg>`))

type app struct {
	revision                           *ui.Signal[int]
	editOpen                           *ui.Signal[bool]
	nrptOpen                           *ui.Signal[bool]
	rules                              []rule
	search, fallback, fallbackProtocol string
	automatic                          bool
	selected                           int
	editing                            bool
	draft                              rule
	editIndex                          int
	errorText                          string
	window                             *mygo.Window
	publicIP                           string
	publicIPStatus                     string
	lastIPCheck, nextIPCheck           time.Time
	refreshTimer                       *time.Timer
	checkingIP                         bool
	closed                             bool
	operationBusy                      bool
	operationStatus                    string
	windowSize                         windowSize
	showNRPT                           bool
	nrptOutput                         string
	publicIPKnown                      bool
	appliedRules                       []rule
	appliedPolicies                    []policyRule
	failedPolicyKey                    string
}

func newApp() *app {
	a := &app{selected: -1, windowSize: loadWindowSize(), operationStatus: "Apply requests administrator approval"}
	var err error
	a.rules, err = loadRules()
	if err != nil {
		a.operationStatus = "Could not load saved rules: " + err.Error()
	}
	a.appliedRules, a.appliedPolicies, err = loadApplied()
	if err != nil {
		a.operationStatus = "Could not load applied rule state: " + err.Error()
	}
	return a
}

func (a *app) runOperation(apply bool) {
	if a.operationBusy {
		return
	}
	snapshot := append([]rule(nil), a.rules...)
	var policies []policyRule
	if apply {
		ip := ""
		if a.publicIPKnown {
			ip = a.publicIP
		}
		var err error
		policies, err = policiesForIP(snapshot, ip)
		if err != nil {
			a.operationStatus = err.Error()
			return
		}
		a.failedPolicyKey = ""
	}
	a.operationBusy = true
	a.operationStatus = "Working…"
	if apply {
		a.operationStatus = "Waiting for administrator approval…"
	}
	go func() {
		var err error
		applied := false
		if apply {
			err = applyPolicies(policies)
			if err == nil {
				applied = true
				if saveErr := saveRules(snapshot); saveErr != nil {
					err = fmt.Errorf("rules applied, but saving the rule list failed: %w", saveErr)
				}
				if saveErr := saveApplied(snapshot, policies); saveErr != nil {
					err = fmt.Errorf("rules applied, but saving applied state failed: %w", saveErr)
				}
			}
		} else {
			err = flushDNS()
		}
		a.window.Update(func() {
			defer a.notify()
			if a.closed {
				return
			}
			a.operationBusy = false
			if applied {
				a.appliedRules = snapshot
				a.appliedPolicies = policies
			}
			if err != nil {
				a.operationStatus = err.Error()
			} else if apply {
				a.operationStatus = "NRPT rules applied"
			} else {
				a.operationStatus = "DNS cache flushed"
			}
			if err == nil {
				a.reconcileConditions()
			}
		})
	}()
}

func (a *app) reconcileConditions() {
	if a.operationBusy || !a.publicIPKnown || len(a.appliedRules) == 0 {
		return
	}
	policies, err := policiesForIP(a.appliedRules, a.publicIP)
	if err != nil {
		a.operationStatus = "Cannot evaluate conditions: " + err.Error()
		return
	}
	if slices.EqualFunc(policies, a.appliedPolicies, func(a, b policyRule) bool { return a.Resolver == b.Resolver && slices.Equal(a.Namespace, b.Namespace) }) {
		a.failedPolicyKey = ""
		return
	}
	key := fmt.Sprint(policies)
	if key == a.failedPolicyKey {
		return
	}
	snapshot := append([]rule(nil), a.appliedRules...)
	a.operationBusy = true
	a.operationStatus = "Public IP changed; waiting for administrator approval…"
	go func() {
		err := applyPolicies(policies)
		applied := err == nil
		if err == nil {
			if e := saveApplied(snapshot, policies); e != nil {
				err = fmt.Errorf("rules updated, but applied state could not be saved: %w", e)
			}
		}
		a.window.Update(func() {
			defer a.notify()
			if a.closed {
				return
			}
			a.operationBusy = false
			if applied {
				a.appliedPolicies = policies
			}
			if err != nil {
				a.failedPolicyKey = key
				a.operationStatus = "Conditional rules may be out of date: " + err.Error()
				return
			}
			a.failedPolicyKey = ""
			a.operationStatus = "Conditional NRPT rules updated"
			a.reconcileConditions()
		})
	}()
}

func (a *app) persistRules() {
	if err := saveRules(a.rules); err != nil {
		a.operationStatus = "Could not save rules: " + err.Error()
	} else {
		a.operationStatus = "Rules saved; select Apply to update Windows"
	}
}

func (a *app) showNRPTRules() {
	if a.operationBusy {
		return
	}
	a.operationBusy = true
	a.operationStatus = "Loading NRPT rules…"
	go func() {
		output, err := readNRPTRules()
		a.window.Update(func() {
			defer a.notify()
			if a.closed {
				return
			}
			a.operationBusy = false
			if err != nil {
				a.operationStatus = "Could not read NRPT rules: " + err.Error()
			} else {
				a.nrptOutput = output
				a.showNRPT = true
				a.operationStatus = "NRPT rules loaded"
			}
			a.reconcileConditions()
		})
	}()
}
func fetchPublicIPv4(client *http.Client, endpoint string) (string, error) {
	resp, err := client.Get(endpoint)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("lookup returned HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 256))
	if err != nil {
		return "", err
	}
	ip, err := netip.ParseAddr(strings.TrimSpace(string(body)))
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return "", fmt.Errorf("lookup returned an invalid public IPv4 address")
	}
	return ip.String(), nil
}

// fallbackHTTPClient resolves names through the specified DNS server directly.
// Keeping the URL's hostname intact preserves TLS hostname verification.
func fallbackHTTPClient(dnsAddress string) *http.Client {
	resolver := &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, network, dnsAddress)
	}}
	dialer := &net.Dialer{Resolver: resolver}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.Proxy = nil
	transport.DialContext = dialer.DialContext
	return &http.Client{Transport: transport, Timeout: 8 * time.Second}
}

func lookupPublicIPv4(normal, fallback *http.Client, endpoint string) (string, error) {
	ip, err := fetchPublicIPv4(normal, endpoint)
	if err == nil {
		return ip, nil
	}
	ip, fallbackErr := fetchPublicIPv4(fallback, endpoint)
	if fallbackErr != nil {
		return "", fmt.Errorf("normal lookup failed: %v; fallback lookup failed: %w", err, fallbackErr)
	}
	return ip, nil
}

func (a *app) refreshPublicIP() {
	if a.checkingIP {
		return
	}
	a.scheduleIPRefresh()
	a.checkingIP = true
	a.publicIPStatus = ""
	go func() {
		ip, err := lookupPublicIPv4(&http.Client{Timeout: 8 * time.Second}, fallbackHTTPClient("1.1.1.1:53"), "https://api.ipify.org")
		a.window.Update(func() {
			defer a.notify()
			if a.closed {
				return
			}
			a.checkingIP = false
			if err != nil {
				a.publicIPKnown = false
				a.publicIPStatus = "Lookup failed. Use refresh to try again."
				for _, r := range a.appliedRules {
					if r.active && r.publicIP != "" {
						a.operationStatus = "Public IP unavailable; conditional NRPT rules may be out of date."
						break
					}
				}
				return
			}
			a.publicIP = ip
			a.publicIPKnown = true
			a.lastIPCheck = time.Now()
			a.publicIPStatus = ""
			a.reconcileConditions()
		})
	}()
}
func (a *app) openEditor(index int) {
	a.editIndex = index
	a.draft = rule{protocol: "UDP", active: true}
	if index >= 0 {
		a.draft = a.rules[index]
		if names, err := parseDomains(a.draft.domain); err == nil {
			a.draft.domain = strings.Join(names, ", ")
		}
	}
	a.errorText = ""
	a.editing = true
}
func (a *app) saveRule() {
	a.draft.domain = strings.TrimSpace(a.draft.domain)
	a.draft.resolver = strings.TrimSpace(a.draft.resolver)
	a.draft.publicIP = strings.TrimSpace(a.draft.publicIP)
	if _, err := makePolicies([]rule{{domain: a.draft.domain, resolver: a.draft.resolver, protocol: a.draft.protocol, publicIP: a.draft.publicIP, active: true}}); err != nil {
		a.errorText = err.Error()
		return
	}
	names, _ := parseDomains(a.draft.domain)
	a.draft.domain = strings.Join(names, ", ")
	resolvers, _ := parseResolvers(a.draft.resolver)
	a.draft.resolver = strings.Join(resolvers, ", ")
	if a.editIndex >= 0 {
		a.rules[a.editIndex] = a.draft
		a.selected = a.editIndex
	} else {
		a.rules = append(a.rules, a.draft)
		a.selected = len(a.rules) - 1
	}
	a.editing = false
}
func (a *app) notify() {
	if a.revision != nil {
		a.revision.Update(func(v int) int { return v + 1 })
	}
	if a.nrptOpen != nil && a.showNRPT {
		a.showNRPT = false
		a.nrptOpen.Set(true)
	}
}
func (a *app) view() {
	c := ui.Current()
	countdownTick := ui.NewSignal(c.Now())
	var cancelTick func()
	var tick func()
	tick = func() {
		countdownTick.Set(c.Now())
		cancelTick = c.After(time.Second, tick)
	}
	cancelTick = c.After(time.Second, tick)
	ui.OnCleanup(func() { cancelTick() })
	a.revision = ui.NewSignal(0)
	a.editOpen = ui.NewSignal(false)
	a.nrptOpen = ui.NewSignal(false)
	search := ui.NewSignal("")
	openEditor := func(i int) { a.openEditor(i); a.editOpen.Set(true) }
	busy := func() bool { a.revision.Get(); return a.operationBusy }
	const resolverWidth, publicIPWidth, protocolWidth, actionsWidth = 175, 120, 65, 114
	const outerVerticalPadding = 22
	header := style.Of(style.FontSize(11), style.FontWeight(style.Bold), style.TextColor(style.Palette.TextMuted))
	var content, footer ui.Element
	ui.Column().Style(style.Width(style.Fill), style.Height(style.Fill), style.Background(style.Palette.Background)).Children(func() {
		ui.ScrollView().Style(style.Shrink(1), style.MinHeight(0)).Children(func() {
			content = ui.Column().Style(style.Padding(outerVerticalPadding, 26, 10), style.Gap(14))
			content.Children(func() {
				ui.Row().Style(style.Align(style.Center), style.Gap(12)).Children(func() {
					ui.Text("Conditional DNS Manager").Style(style.FontSize(27), style.FontWeight(style.Bold), style.Grow(1))
					ui.ButtonBase().Label("Toggle theme").Tooltip("Toggle theme").Style(style.Width(36), style.Height(36), style.Align(style.Center), style.Justify(style.Center)).Children(func() {
						ui.DynamicOn(func() bool { return ui.Current().Theme().Dark }, func(dark bool) {
							icon := moonIcon
							if dark {
								icon = sunIcon
							}
							ui.Icon(icon).Style(style.FontSize(20))
						})
					}).OnClick(func() {
						target := mygo.ThemeDark
						if ui.Current().Theme().Dark {
							target = mygo.ThemeLight
						}
						mygo.Theme.SetSource(target)
						if err := saveTheme(string(target)); err != nil {
							a.operationStatus = err.Error()
						}
						a.notify()
					})
				})
				section("NETWORK STATUS & FALLBACK")
				ui.Row().Style(style.Gap(14), style.Align(style.Stretch)).Children(func() {
					card(func() {
						ui.Row().Style(style.Align(style.Center), style.Gap(8)).Children(func() {
							ui.Text("Current public IPv4").Style(style.FontWeight(style.Bold), style.Grow(1))
							ui.Button("Refresh").Disabled(func() bool { a.revision.Get(); return a.checkingIP }).OnClick(func() { a.refreshPublicIP(); a.notify() })
						})
						ui.Text(func() string {
							a.revision.Get()
							if a.publicIP == "" {
								return "Not checked"
							}
							return a.publicIP
						}).Style(style.FontSize(22), style.FontWeight(style.Bold))
						ui.Text(func() string {
							a.revision.Get()
							countdownTick.Get()
							last := "Last checked: Never"
							if !a.lastIPCheck.IsZero() {
								last = "Last checked: " + a.lastIPCheck.Format("3:04:05 PM")
							}
							if !a.nextIPCheck.IsZero() {
								seconds := max(0, int(math.Ceil(a.nextIPCheck.Sub(c.Now()).Seconds())))
								last += fmt.Sprintf("  ·  Next check: in %ds", seconds)
							}
							return last
						}).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
						ui.Show(func() bool { a.revision.Get(); return a.publicIPStatus != "" }, func() {
							ui.Text(func() string { a.revision.Get(); return a.publicIPStatus }).Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
						})
					})
					card(func() {
						ui.Text("Default DNS resolver").Style(style.FontWeight(style.Bold))
						ui.Text("Managed by Windows").Style(style.FontSize(20), style.FontWeight(style.Bold))
						ui.Text("Unmatched domains use your network's DNS settings.").Style(style.FontSize(12), style.TextColor(style.Palette.TextMuted))
					})
				})
				section("CONDITIONAL DOMAIN ROUTING")
				ui.Column().Style(style.BorderWidth(1), style.BorderColor(style.Palette.Border), style.Padding(12), style.Gap(10), style.Radius(8)).Children(func() {
					ui.Row().Style(style.Gap(12)).Children(func() {
						ui.TextInput(search).Placeholder("Search domains...").Label("Search domains").Style(style.Grow(1))
						ui.PrimaryButton("+ Add rule").Disabled(busy).OnClick(func() { openEditor(-1) })
					})
					ui.Row().Style(style.Gap(12)).Children(func() {
						ui.Text("DOMAIN / SUFFIX").Style(header, style.Width(0), style.Grow(1))
						ui.Text("TARGET RESOLVER").Style(header, style.Width(resolverWidth))
						ui.Text("PUBLIC IP").Style(header, style.Width(publicIPWidth))
						ui.Text("PROTOCOL").Style(header, style.Width(protocolWidth))
						ui.Text("ACTIVE").Style(header, style.Width(actionsWidth))
					})
					ui.Dynamic(func() {
						a.revision.Get()
						query := strings.ToLower(strings.TrimSpace(search.Get()))
						count := 0
						for i := range a.rules {
							r := a.rules[i]
							idx := i
							if !strings.Contains(strings.ToLower(r.domain), query) {
								continue
							}
							count++
							ui.Row().Style(style.Gap(12), style.Align(style.Center)).Children(func() {
								ui.ButtonBase().Label(r.domain).Tooltip("Edit "+r.domain).Style(style.Width(0), style.Grow(1), style.MinWidth(0), style.MinHeight(32), style.Justify(style.Center)).Children(func() {
									ui.Text(r.domain).Style(style.SingleLine(true), style.Ellipsis("…"))
								}).Disabled(a.operationBusy).OnClick(func() { a.selected = idx; openEditor(idx) })
								ui.Text(r.resolver).Tooltip(r.resolver).Style(style.Width(resolverWidth), style.SingleLine(true), style.Ellipsis("…"))
								condition := r.publicIP
								if condition == "" {
									condition = "Any"
								}
								ui.Text(condition).Tooltip(condition).Style(style.Width(publicIPWidth), style.SingleLine(true), style.Ellipsis("…"))
								ui.Text(r.protocol).Style(style.Width(protocolWidth))
								mismatch := conditionMismatch(r.publicIP, a.publicIP, a.publicIPKnown)
								active := ui.NewSignal(r.active && !mismatch)
								ui.Row().Style(style.Width(actionsWidth), style.Gap(6), style.Align(style.Center), style.Justify(style.SpaceBetween)).Children(func() {
									ui.Switch(active, "").Label("Active: " + r.domain).Disabled(a.operationBusy || mismatch).OnChange(func() { a.rules[idx].active = active.Peek(); a.persistRules(); a.notify() })
									ui.Button("Delete").Disabled(a.operationBusy).OnClick(func() {
										a.rules = append(a.rules[:idx], a.rules[idx+1:]...)
										if a.selected == idx {
											a.selected = -1
										} else if a.selected > idx {
											a.selected--
										}
										a.persistRules()
										a.notify()
									})
								})
							})
						}
						if count == 0 {
							message := "No rules yet. Add a rule to get started."
							if query != "" {
								message = "No rules match your search."
							}
							ui.Text(message).Style(style.TextColor(style.Palette.TextMuted))
						}
					})
				})
			})
		})
		footer = ui.Row().Style(style.Padding(10, 26, outerVerticalPadding), style.Gap(10), style.Align(style.Center), style.NoShrink(true))
		footer.Children(func() {
			ui.Text(func() string { a.revision.Get(); return a.operationStatus }).Style(style.Grow(1), style.TextColor(style.Palette.TextMuted))
			ui.Button("Flush DNS cache").Disabled(busy).OnClick(func() { a.runOperation(false); a.notify() })
			ui.Button("View NRPT rules").Disabled(busy).OnClick(func() { a.showNRPTRules(); a.notify() })
			ui.PrimaryButton("Apply").Disabled(busy).OnClick(func() { a.runOperation(true); a.notify() })
		})
	})
	contentSize, footerSize := content.Size(), footer.Size()
	ui.Watch(func() int {
		return int(math.Ceil(float64((contentSize.Get().Height + footerSize.Get().Height) * c.Zoom())))
	}, func(height, _ int) {
		if height > 0 && a.window != nil {
			c.Post(func() { a.fitWindowHeight(height) })
		}
	})
	ui.Dialog(a.editOpen, func(panel ui.Element) {
		domain := ui.NewSignal(a.draft.domain)
		resolver := ui.NewSignal(a.draft.resolver)
		publicIP := ui.NewSignal(a.draft.publicIP)
		active := ui.NewSignal(a.draft.active)
		problem := ui.NewSignal("")
		ui.Column().Style(style.Width(440), style.Gap(12)).Children(func() {
			title := "Add conditional DNS rule"
			if a.editIndex >= 0 {
				title = "Edit conditional DNS rule"
			}
			ui.Text(title).Style(style.FontSize(21), style.FontWeight(style.Bold))
			ui.Field("Domain suffixes", func() { ui.TextInput(domain).Placeholder("example.local, example.com") })
			ui.Text("Separate domains with commas or spaces.").Style(style.FontSize(12))
			ui.Field("Target resolver IPs", func() { ui.TextInput(resolver).Placeholder("10.0.0.53, 10.0.0.54") })
			ui.Text("Separate resolver IPs with commas or spaces.").Style(style.FontSize(12))
			ui.Field("Public IPv4 condition (optional)", func() { ui.TextInput(publicIP).Placeholder("12.34.56.78 or 142.110.0.0/16") })
			ui.Text("Leave blank to apply on any network.").Style(style.FontSize(12))
			ui.Text("NRPT uses the Windows DNS client; custom ports and per-rule DoH/DoT are not supported.").Style(style.FontSize(12))
			ui.Checkbox(active, "Rule active")
			ui.Text(problem).Style(style.TextColor(style.Palette.Danger))
			ui.Row().Style(style.Gap(8)).Children(func() {
				ui.Text("").Style(style.Grow(1))
				ui.Button("Cancel").OnClick(func() { a.editing = false; a.editOpen.Set(false) })
				ui.PrimaryButton("Save rule").OnClick(func() {
					a.draft.domain = domain.Peek()
					a.draft.resolver = resolver.Peek()
					a.draft.publicIP = publicIP.Peek()
					a.draft.active = active.Peek()
					a.saveRule()
					problem.Set(a.errorText)
					if !a.editing {
						a.persistRules()
						a.editOpen.Set(false)
						a.notify()
					}
				})
			})
		})
	})
	ui.Dialog(a.nrptOpen, func(panel ui.Element) {
		size := c.Size()
		panel.Label("Windows NRPT rules dialog").Style(style.MinWidth(0), style.MaxWidth(640), style.Width(func() float32 {
			return min(640, size.Get().Width-48)
		}))
		ui.Text("Windows NRPT rules").Style(style.FontSize(21), style.FontWeight(style.Bold))
		ui.ScrollView().Label("NRPT rule output").Style(style.Overflow(style.ScrollBoth), style.Width(style.Fill), style.MinWidth(0), style.MaxHeight(func() float32 {
			return max(80, size.Get().Height-160)
		})).Children(func() {
			ui.Text(a.nrptOutput).Style(style.Font("monospace"))
		})
		ui.Button("Close").Style(style.AlignSelf(style.End)).OnClick(func() { a.nrptOpen.Set(false) })
	})
}

func (a *app) scheduleIPRefresh() {
	if a.refreshTimer != nil {
		a.refreshTimer.Stop()
	}
	deadline := time.Now().Add(30 * time.Second)
	a.nextIPCheck = deadline
	a.refreshTimer = time.AfterFunc(time.Until(deadline), func() {
		a.window.Update(func() {
			defer a.notify()
			if !a.closed && a.nextIPCheck == deadline {
				if a.checkingIP {
					a.scheduleIPRefresh()
				} else {
					a.refreshPublicIP()
				}
			}
		})
	})
}
func section(s string) {
	ui.Text(s).Style(style.FontSize(14), style.FontWeight(style.Bold), style.TextColor(style.Palette.TextMuted))
}
func card(fn func()) {
	panel := style.LightDark(style.Hex("#ffffff"), style.Hex("#242428"))
	ui.Column().Style(style.Grow(1), style.MinWidth(0), style.Background(panel), style.BorderWidth(1), style.BorderColor(style.Palette.Border), style.Radius(8), style.Padding(18), style.Gap(10)).Children(fn)
}

func (a *app) fitWindowHeight(contentHeight int) {
	w := a.window
	if a.closed || w.IsMaximized() || w.IsMinimized() {
		return
	}
	bounds := w.Bounds()
	_, currentContentHeight := w.ContentSize()
	frameHeight := max(0, bounds.Height-currentContentHeight)
	workArea := mygo.Screen.DisplayMatching(bounds).WorkArea
	available := workArea.Y + workArea.Height - max(workArea.Y, bounds.Y)
	height := max(500, min(contentHeight+frameHeight, available))
	if height != bounds.Height {
		w.SetSize(bounds.Width, height)
	}
}

func main() {
	a := newApp()
	mygo.App.WhenReady(func() {
		if theme := loadTheme(); theme != "" {
			mygo.Theme.SetSource(mygo.ThemeSource(theme))
		}
		workArea := mygo.Screen.PrimaryDisplay().WorkArea
		if workArea.Width >= 680 && a.windowSize.Width > workArea.Width {
			a.windowSize.Width = workArea.Width
		}
		if workArea.Height >= 500 && a.windowSize.Height > workArea.Height {
			a.windowSize.Height = workArea.Height
		}
		a.window = mygo.NewWindow(mygo.WindowOptions{Title: "Conditional DNS Manager", Width: a.windowSize.Width, Height: a.windowSize.Height, MinWidth: 680, MinHeight: 500, Content: ui.View(a.view)})
		if err := a.window.SetIcon(asset.AppIcon); err != nil {
			log.Printf("window icon: %v", err)
		}
		showWindow := func() { a.window.Show(); a.window.Restore(); a.window.Focus() }
		tray, err := mygo.NewTray(mygo.TrayOptions{
			Icon:    asset.AppIcon,
			ToolTip: "Conditional DNS Manager",
			Menu: mygo.NewMenu([]*mygo.MenuItem{
				{Label: "Open Conditional DNS Manager", Click: func(*mygo.MenuItem, *mygo.Window) { showWindow() }},
				mygo.Separator(),
				{Label: "Quit", Click: func(*mygo.MenuItem, *mygo.Window) { mygo.App.Quit() }},
			}),
		})
		if err != nil {
			log.Printf("system tray unavailable: %v", err)
			a.operationStatus = "System tray unavailable; the window will minimize normally."
		} else {
			tray.OnClick(showWindow)
			a.window.OnMinimize(func() { a.window.Hide() })
		}
		a.window.OnResize(func() {
			if !a.window.IsMaximized() && !a.window.IsMinimized() {
				w, h := a.window.Size()
				if w >= 680 && h >= 500 {
					a.windowSize = windowSize{Width: w, Height: h}
				}
			}
		})
		a.window.OnClosed(func() {
			if tray != nil {
				tray.Destroy()
			}
			_ = saveWindowSize(a.windowSize)
			a.closed = true
			if a.refreshTimer != nil {
				a.refreshTimer.Stop()
			}
		})
		a.refreshPublicIP()
	})
	if err := mygo.App.Run(); err != nil {
		log.Fatal(err)
	}
}
