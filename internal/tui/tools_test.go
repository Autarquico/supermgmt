package tui

import (
	"context"
	"fmt"
	"os/exec"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"github.com/autarquico/supermgmt/internal/api/wire"
	"github.com/autarquico/supermgmt/internal/domain"
	smerr "github.com/autarquico/supermgmt/internal/errors"
)

const (
	btopGuide = "https://github.com/aristocratos/btop#installation"
	bmonGuide = "https://github.com/tgraf/bmon#installation"
)

// withMonitors gives web-1 the btop and bmon capabilities and records the
// tool of every session the fake issues.
func withMonitors(api *fakeAPI) *[]string {
	api.nodes[0].Capabilities = append(api.nodes[0].Capabilities,
		wire.Capability{Name: "tool.btop", Available: true, CheckedAt: epoch},
		wire.Capability{Name: "tool.bmon", Available: true, CheckedAt: epoch})
	var tools []string
	var probe handoffProbe
	api.handoff = func(ctx context.Context, node domain.ID, tool string) (Handoff, error) {
		tools = append(tools, tool)
		return probe.handoff("/bin/true")(ctx, node, tool)
	}
	return &tools
}

func palette(h *harness, line string) tea.Cmd {
	h.press("/")
	h.typeText(line)
	return h.send(keyMsg("enter"))
}

func TestToolKeysOpenASessionFromTheNodeScreenAndTheTree(t *testing.T) {
	for _, tc := range []struct{ key, tool string }{{"t", "btop"}, {"b", "bmon"}} {
		for _, screen := range []string{"tree", "node"} {
			t.Run(fmt.Sprintf("key %s opens %s from the %s", tc.key, tc.tool, screen), func(t *testing.T) {
				api := newFake()
				tools := withMonitors(api)
				h := newHarness(t, api, 100, 28)
				h.start()
				h.press("2")
				h.selectNode("web-1")
				if screen == "node" {
					h.press("enter")
				}
				open := h.send(keyMsg(tc.key))
				contains(t, h.view(), "opening "+tc.tool+" on web-1")
				h.drain(returnFromChild(t, h, open(), nil))
				if len(*tools) != 1 || (*tools)[0] != tc.tool {
					t.Errorf("sessions issued = %v, want [%s]", *tools, tc.tool)
				}
				contains(t, h.view(), "back from "+tc.tool+" on web-1")
			})
		}
	}
}

func TestToolPaletteCommands(t *testing.T) {
	for _, tool := range []string{"btop", "bmon"} {
		for _, ref := range []string{"web-1", "web", string(idWeb)} {
			t.Run(fmt.Sprintf("%s resolves the node by %s", tool, ref), func(t *testing.T) {
				api := newFake()
				tools := withMonitors(api)
				h := newHarness(t, api, 100, 28)
				h.start()
				open := palette(h, tool+" "+ref)
				h.drain(returnFromChild(t, h, open(), nil))
				if len(*tools) != 1 || (*tools)[0] != tool {
					t.Errorf("sessions issued = %v, want [%s]", *tools, tool)
				}
				contains(t, h.view(), "back from "+tool+" on web-1")
			})
		}
	}

	t.Run("ssh accepts bmon", func(t *testing.T) {
		api := newFake()
		tools := withMonitors(api)
		h := newHarness(t, api, 100, 28)
		h.start()
		h.drain(returnFromChild(t, h, palette(h, "ssh web bmon")(), nil))
		if len(*tools) != 1 || (*tools)[0] != "bmon" {
			t.Errorf("sessions issued = %v, want [bmon]", *tools)
		}
	})
}

func TestToolPaletteCommandsTakeExactlyOneArgument(t *testing.T) {
	for _, line := range []string{"btop", "bmon", "btop web-1 extra", "bmon nowhere extra"} {
		t.Run(line, func(t *testing.T) {
			api := newFake()
			withMonitors(api)
			h := newHarness(t, api, 100, 28)
			h.start()
			if cmd := palette(h, line); cmd != nil {
				t.Error("a command with the wrong arity started something")
			}
			contains(t, h.view(), "usage: "+strings.Fields(line)[0]+" <node>")
			lacks(t, h.view(), "no node matches")
			if api.count("OpenSession") != 0 {
				t.Error("a session was opened")
			}
		})
	}

	t.Run("unknown node", func(t *testing.T) {
		h := newHarness(t, newFake(), 100, 28)
		h.start()
		palette(h, "bmon nowhere")
		contains(t, h.view(), `no node matches "nowhere"`)
	})
}

func TestToolKeysAndCommandsAreRefusedOnAGuest(t *testing.T) {
	for _, key := range []string{"t", "b"} {
		for _, onNodeScreen := range []bool{false, true} {
			t.Run(key, func(t *testing.T) {
				api := withProxmox(newFake())
				h := newHarness(t, api, 120, 30)
				h.start()
				h.press("2")
				h.selectNode("web")
				if onNodeScreen {
					h.press("enter")
				}
				h.press(key)
				contains(t, h.view(), "web is a Proxmox guest: it has no SSH endpoint")
				if api.count("OpenSession") != 0 {
					t.Error("a session reached the API for a guest")
				}
			})
		}
	}
	for _, tool := range []string{"btop", "bmon"} {
		t.Run("palette "+tool, func(t *testing.T) {
			api := withProxmox(newFake())
			h := newHarness(t, api, 120, 30)
			h.start()
			palette(h, tool+" web")
			contains(t, h.view(), "web is a Proxmox guest: it has no SSH endpoint")
			if api.count("OpenSession") != 0 {
				t.Error("a session reached the API for a guest")
			}
		})
	}
}

func TestMissingToolShowsTheInstallGuideAndOpensNothing(t *testing.T) {
	tests := []struct{ tool, key, guide string }{{"btop", "t", btopGuide}, {"bmon", "b", bmonGuide}}
	for _, tc := range tests {
		for _, width := range []int{60, 80} {
			for _, via := range []string{"key", "palette"} {
				t.Run(fmt.Sprintf("%s via %s at %d columns", tc.tool, via, width), func(t *testing.T) {
					api := newFake() // web-1 has neither tool.btop nor tool.bmon
					h := newHarness(t, api, width, 24)
					h.start()
					h.press("2")
					h.selectNode("web-1")
					if via == "key" {
						h.press(tc.key)
					} else {
						palette(h, tc.tool+" web-1")
					}
					contains(t, h.view(), tc.tool+" is not installed")
					if width == 80 {
						contains(t, h.view(), tc.guide)
					}
					if api.count("OpenSession") != 0 {
						t.Error("a session was opened for a missing tool")
					}
				})
			}
		}
	}

	t.Run("the notice says SuperMgmt never installs it", func(t *testing.T) {
		h := newHarness(t, newFake(), 160, 24)
		h.start()
		h.press("2")
		h.selectNode("web-1")
		h.press("b")
		contains(t, h.view(), bmonGuide+" (on web-1; SuperMgmt never installs it)")
	})
}

func TestExit127OnBtopOrBmonShowsTheInstallGuide(t *testing.T) {
	for _, tc := range []struct{ tool, key, guide string }{{"btop", "t", btopGuide}, {"bmon", "b", bmonGuide}} {
		t.Run(tc.tool, func(t *testing.T) {
			api := newFake()
			withMonitors(api)
			var probe handoffProbe
			api.handoff = probe.handoff("/bin/sh", "-c", "exit 127")
			h := newHarness(t, api, 160, 24)
			h.start()
			h.press("2")
			h.selectNode("web-1")
			open := h.send(keyMsg(tc.key))
			notFound := exec.CommandContext(context.Background(), "/bin/sh", "-c", "exit 127").Run()
			h.drain(returnFromChild(t, h, open(), notFound))
			contains(t, h.view(), tc.tool+" is not installed: "+tc.guide)
			if calls := probe.snapshot(); len(calls) != 1 || calls[0].code != 127 {
				t.Errorf("Done calls = %+v, want one with code 127", calls)
			}
		})
	}
}

func TestServerRefusingAnAbsentToolShowsTheInstallGuide(t *testing.T) {
	api := newFake()
	withMonitors(api) // the TUI's capabilities are stale: the server knows better
	api.hook("OpenSession", func(context.Context) error {
		return smerr.New(smerr.CodeCapabilityUnavailable, "", "bmon is not installed on the node")
	})
	h := newHarness(t, api, 160, 24)
	h.start()
	h.press("2")
	h.selectNode("web-1")
	h.send(h.send(keyMsg("b"))())
	contains(t, h.view(), "bmon is not installed: "+bmonGuide)
	if h.m.handingOff {
		t.Error("input stays locked after the refusal")
	}
}

func TestOtherOpenErrorsKeepTheirHandling(t *testing.T) {
	for name, err := range map[string]error{
		"another capability error": smerr.New(smerr.CodeCapabilityUnavailable, "", "node.ssh is unavailable"),
		"unreachable":              smerr.New(smerr.CodeNodeUnreachable, "", "dial timed out"),
	} {
		t.Run(name, func(t *testing.T) {
			api := newFake()
			withMonitors(api)
			api.hook("OpenSession", func(context.Context) error { return err })
			h := newHarness(t, api, 160, 24)
			h.start()
			h.press("2")
			h.selectNode("web-1")
			h.send(h.send(keyMsg("b"))())
			contains(t, h.view(), "cannot open a session: ")
			lacks(t, h.view(), "never installs it")
		})
	}
}

func TestUnknownToolListsEveryToolOfTheWire(t *testing.T) {
	h := newHarness(t, newFake(), 120, 24)
	h.start()
	palette(h, "ssh web emacs")
	contains(t, h.view(), `unknown tool "emacs": use shell, lazydocker, btop, bmon or tmux`)
}

func TestToolKeysAreHintedExceptOnAGuest(t *testing.T) {
	h := newHarness(t, newFake(), 80, 24)
	h.start()
	h.press("2")
	contains(t, h.view(), "t btop  b bmon")
	h.press("enter")
	contains(t, h.view(), "t btop  b bmon")

	g := newHarness(t, withProxmox(newFake()), 80, 24)
	g.start()
	g.press("2")
	g.selectNode("web")
	lacks(t, g.view(), "b bmon")
	g.press("enter")
	lacks(t, g.view(), "b bmon")
}

func TestKeyHintsKeepTheirWordingAcrossGuestAndNonGuestRows(t *testing.T) {
	for _, tc := range []struct {
		width int
		want  []string
	}{
		{120, []string{"j/k move", "v services", "/ command", "t btop  b bmon"}},
		{80, []string{"v svc", "/ cmd", "t btop  b bmon"}},
	} {
		t.Run(fmt.Sprintf("resources at %d columns", tc.width), func(t *testing.T) {
			h := newHarness(t, withProxmox(newFake()), tc.width, 30)
			h.start()
			h.press("2")
			h.selectNode("pve1")
			host := h.m.keyHints(tc.width)
			for _, w := range tc.want {
				contains(t, host, w)
			}
			h.selectNode("web")
			guest := h.m.keyHints(tc.width)
			lacks(t, guest, "btop")
			for _, w := range tc.want[:len(tc.want)-1] {
				contains(t, guest, w)
			}
		})
	}

	t.Run("node keeps esc back at 120 columns for a guest and a host", func(t *testing.T) {
		h := newHarness(t, withProxmox(newFake()), 120, 30)
		h.start()
		h.press("2")
		h.selectNode("web")
		h.press("enter")
		contains(t, h.m.keyHints(120), "v services  esc back  / command")
		h.press("esc", "g")
		h.selectNode("pve1")
		h.press("enter")
		contains(t, h.m.keyHints(120), "v services  s ssh  d docker  t btop  b bmon  p probe  esc back  / command")
	})
}

func TestTheMissingToolNoticeIsAnErrorOnEveryPath(t *testing.T) {
	h := newHarness(t, newFake(), 100, 24)
	h.start()
	h.press("2")
	h.selectNode("web-1")
	h.press("b")
	if !h.m.notice.isErr {
		t.Error("a missing tool is not an error notice when the key is pressed")
	}
}

func TestHelpAndPaletteListBtopAndBmonAt80Columns(t *testing.T) {
	h := newHarness(t, newFake(), 80, 24)
	h.start()
	h.press("?")
	contains(t, h.view(), "btop, bmon")
	h.press("esc", "/")
	contains(t, h.view(), "ssh · btop · bmon")
}
