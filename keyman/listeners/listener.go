package listeners

import (
	"context"
	"golang.org/x/crypto/ssh/agent"
)

const (
	STATUS_OK      = "ok"
	STATUS_STOPPED = "stopped"

	ERR_DISABLE = 0
	ERR_ABORTED = 1
)

// connAgentProvider is implemented by agents that want to know where a request comes from.
type connAgentProvider interface {
	ForConn(listener string, pid uint32) agent.Agent
}

// AgentFor returns the agent to serve a new connection of the given listener.
// pid is the client process id, 0 if unknown.
func AgentFor(a agent.Agent, listener string, pid uint32) agent.Agent {
	if p, ok := a.(connAgentProvider); ok {
		return p.ForConn(listener, pid)
	}
	return a
}

type Listener interface {
	Run(ctx context.Context, agent agent.Agent) error
	Name() string
	Stop() error
	LastError() error
	Running() bool
}

type ListenerError struct {
	msg  string // description of error
	code int
}

func (e *ListenerError) Error() string { return e.msg }
func (e *ListenerError) Code() int     { return e.code }
