package project

import "slices"

// State represents one of the 8 project lifecycle states.
type State string

const (
	StateCreated          State = "created"
	StateInvestigating    State = "investigating"
	StateAwaitingApproval State = "awaiting_approval"
	StateVerifying        State = "verifying"
	StateReporting        State = "reporting"
	StateDone             State = "done"
	StateFailed           State = "failed"
	StateCancelled        State = "cancelled"
)

// SystemActor is the reserved actor name used for engine-initiated state transitions.
const SystemActor = "system"

// AllStates lists all 8 valid project states.
var AllStates = []State{
	StateCreated,
	StateInvestigating,
	StateAwaitingApproval,
	StateVerifying,
	StateReporting,
	StateDone,
	StateFailed,
	StateCancelled,
}

// NonTerminalStates lists the 5 states from which a project may be cancelled.
var NonTerminalStates = []State{
	StateCreated,
	StateInvestigating,
	StateAwaitingApproval,
	StateVerifying,
	StateReporting,
}

// allowedTransitions is the single server-side source of truth for permitted state transitions.
var allowedTransitions = map[State][]State{
	StateCreated:          {StateInvestigating, StateCancelled},
	StateInvestigating:    {StateAwaitingApproval, StateCancelled, StateFailed},
	StateAwaitingApproval: {StateVerifying, StateCancelled},
	StateVerifying:        {StateReporting, StateCancelled, StateFailed},
	StateReporting:        {StateDone, StateCancelled, StateFailed},
	StateDone:             nil,
	StateFailed:           nil,
	StateCancelled:        nil,
}

// IsValidState reports whether s is one of the 8 defined project states.
func IsValidState(s State) bool {
	return slices.Contains(AllStates, s)
}

// IsTerminal reports whether s is a terminal state (done, failed, or cancelled).
func (s State) IsTerminal() bool {
	return s == StateDone || s == StateFailed || s == StateCancelled
}

// CanTransition reports whether transitioning from -> to is permitted by the transition table.
func CanTransition(from, to State) bool {
	targets, ok := allowedTransitions[from]
	if !ok {
		return false
	}
	return slices.Contains(targets, to)
}
