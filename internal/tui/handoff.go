package tui

import (
	"context"
	"errors"
	"fmt"
	"os/exec"
	"time"

	tea "charm.land/bubbletea/v2"

	"github.com/autarquico/supermgmt/internal/api/wire"
	"github.com/autarquico/supermgmt/internal/textsafe"
)

const (
	lazydockerInstall   = "https://github.com/jesseduffield/lazydocker#installation"
	exitCommandNotFound = 127
	exitSignaled        = 255
)

// errHandoffAbandoned ends a session whose command was never started.
var errHandoffAbandoned = errors.New("the terminal handoff was abandoned before it started")

type handoffOpenedMsg struct {
	node wire.Node
	tool wire.Tool
	h    Handoff
	err  error
}

type handoffReturnedMsg struct {
	node wire.Node
	tool wire.Tool
	h    Handoff
	err  error
}

// handoffEndedMsg carries the outcome notice: it is shown only once the
// session end is posted and keys are accepted again.
type handoffEndedMsg struct{ outcome notice }

func hasCapability(n wire.Node, name string) bool {
	for _, c := range n.Capabilities {
		if c.Name == name && c.Available {
			return true
		}
	}
	return false
}

// startHandoff issues an interactive session for the node and tool. The TUI
// ignores input from here until the session has ended, so quitting can never
// strand an issued session or its temporary known_hosts.
func (m *Model) startHandoff(n wire.Node, tool wire.Tool) tea.Cmd {
	if !knownTool(tool) {
		m.notice = notice{text: fmt.Sprintf("unknown tool %q: use shell, lazydocker, btop or tmux", tool), isErr: true}
		return nil
	}
	if !hasCapability(n, "node.ssh") {
		m.notice = notice{text: n.Name + " cannot be reached over SSH (no node.ssh capability)", isErr: true}
		return nil
	}
	if tool == wire.ToolLazydocker && !hasCapability(n, "docker.read") {
		m.notice = notice{text: "Docker is not available on " + n.Name, isErr: true}
		return nil
	}
	if tool == wire.ToolLazydocker && !hasCapability(n, "tool.lazydocker") {
		m.notice = notice{text: "lazydocker is not installed on " + n.Name + "; SuperMgmt never installs it, see " + lazydockerInstall}
		return nil
	}
	m.handingOff = true
	m.say("opening %s on %s…", tool, textsafe.Line(n.Name))
	api, timeout, parent := m.api, m.opts.Timeout, m.ctx
	return func() tea.Msg {
		h, err := openSession(parent, timeout, api, n, tool)
		return handoffOpenedMsg{node: n, tool: tool, h: h, err: err}
	}
}

func knownTool(t wire.Tool) bool {
	for _, known := range wire.AllTools() {
		if t == known {
			return true
		}
	}
	return false
}

// openSession bounds OpenSession by the timeout. A session that is issued
// after the timeout is closed as soon as it arrives, so it never leaks.
func openSession(parent context.Context, timeout time.Duration, api API, n wire.Node, tool wire.Tool) (Handoff, error) {
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	type opened struct {
		h   Handoff
		err error
	}
	done := make(chan opened, 1)
	go func() {
		h, err := api.OpenSession(ctx, n.ID, string(tool))
		done <- opened{h, err}
	}()
	select {
	case o := <-done:
		return o.h, o.err
	case <-ctx.Done():
		go func() {
			if o := <-done; o.err == nil && o.h.Done != nil {
				o.h.Done(0, errHandoffAbandoned)
			}
		}()
		return Handoff{}, timeoutError{timeout}
	}
}

func (m *Model) onHandoffOpened(msg handoffOpenedMsg) tea.Cmd {
	if msg.err != nil {
		m.handingOff = false
		m.failure("cannot open a session", msg.err)
		return nil
	}
	h := msg.h
	returned := func(err error) tea.Msg {
		return handoffReturnedMsg{node: msg.node, tool: msg.tool, h: h, err: err}
	}
	if h.Cmd.Err != nil {
		// A command that cannot start (program not on PATH) must not go through
		// tea.ExecProcess: bubbletea releases and restores the terminal back to
		// back, and its stale renderer goroutine then stops the restarted
		// ticker, so nothing is ever painted again.
		return func() tea.Msg { return returned(h.Cmd.Err) }
	}
	return tea.ExecProcess(h.Cmd, returned)
}

// interruptGrace is how long after a handoff a SIGINT is still taken to be
// the handoff's own Ctrl-C. While the TUI owns the terminal it is in raw mode,
// where Ctrl-C is a key, not a signal, so nothing typed into the TUI is lost.
const interruptGrace = time.Second

// dropInterruptWhileHandingOff drops the SIGINT bubbletea queues when Ctrl-C
// reaches the whole foreground process group: during a handoff it is meant for
// the child, and delivered after the child exits it would kill the TUI. The
// signal can reach the event loop after the handoff ended (seen on macOS,
// #147), so it is dropped for a grace period after that too.
func dropInterruptWhileHandingOff(m tea.Model, msg tea.Msg) tea.Msg {
	if _, interrupt := msg.(tea.InterruptMsg); interrupt {
		if model, ok := m.(*Model); ok && model.handoffInterrupt() {
			return nil
		}
	}
	return msg
}

// handoffInterrupt reports whether an interrupt now belongs to a handoff. A
// clock that stepped back gives a negative elapsed time, which does not count.
func (m *Model) handoffInterrupt() bool {
	if m.handingOff {
		return true
	}
	if m.handedBack.IsZero() {
		return false
	}
	elapsed := m.wallClock.Now().Sub(m.handedBack)
	return elapsed >= 0 && elapsed < interruptGrace
}

// exitOutcome maps the ExecProcess error to Handoff.Done's arguments.
func exitOutcome(err error) (code int, launchErr error) {
	var exited *exec.ExitError
	switch {
	case err == nil:
		return 0, nil
	case errors.As(err, &exited):
		if code := exited.ExitCode(); code >= 0 {
			return code, nil
		}
		return exitSignaled, nil
	}
	return 0, err
}

// onHandoffReturned reports the outcome and ends the session off the Update
// goroutine: Done posts to the daemon.
func (m *Model) onHandoffReturned(msg handoffReturnedMsg) tea.Cmd {
	code, launchErr := exitOutcome(msg.err)
	outcome := handoffOutcome(msg, code, launchErr)
	done := msg.h.Done
	return func() tea.Msg {
		done(code, launchErr)
		return handoffEndedMsg{outcome}
	}
}

func handoffOutcome(msg handoffReturnedMsg, code int, launchErr error) notice {
	name := textsafe.Line(msg.node.Name)
	switch {
	case launchErr != nil:
		return notice{text: fmt.Sprintf("could not start %s on %s: %s", msg.tool, name, textsafe.Line(launchErr.Error())), isErr: true}
	case code == exitCommandNotFound && msg.tool == wire.ToolLazydocker:
		return notice{text: "lazydocker is not installed on " + name + "; SuperMgmt never installs it, see " + lazydockerInstall, isErr: true}
	case code != 0:
		return notice{text: fmt.Sprintf("%s on %s exited with code %d", msg.tool, name, code), isErr: true}
	}
	return notice{text: fmt.Sprintf("back from %s on %s", msg.tool, name)}
}

// onHandoffEnded refreshes what the screen shows: the session may have
// changed the node.
func (m *Model) onHandoffEnded(msg handoffEndedMsg) tea.Cmd {
	m.handingOff = false
	m.handedBack = m.wallClock.Now()
	m.notice = msg.outcome
	return m.reload(true, m.screenLoaders()...)
}
