// slot_update.go - tells a gateway at once that this node has a free slot for it again (NODE-SPEC 3.4, slot_update_v1).
//
// Purpose: a node that serves several gateways reports its free slots with each heartbeat. When a job of one gateway
// ended, the others went on counting the node as full until their next heartbeat (up to heartbeat_interval_s) and
// answered 503, also the main gateway that should come first. The node now sends the new counts when they change from
// "nothing free" to "something free".
//
// Inputs: the shared scheduler's OnFree call (scheduler.go) and the features of the gateway's sign-in answer.
// Output: POST /v1/node/events with only {"slot_update": {available_slots, queued, standby}}, the same three fields as
// in the heartbeat status, sent over the session that belongs to that gateway.
//
// Trust boundary and security: nothing is sent to a gateway that did not list slot_update_v1. The message has counts
// only and never names another gateway or its jobs (CWE-200). At most one is on its way per session (CWE-400); a lost
// one is not repeated, because the next heartbeat carries the same numbers.
// Dependencies: standard library only.
package node

// slotUpdateFeature is what a gateway lists in its sign-in answer when it reads slot updates.
const slotUpdateFeature = "slot_update_v1"

// watchSlots connects the shared scheduler to the sessions. Call once, after the extra sessions exist.
func (n *Node) watchSlots() {
	if len(n.subs) == 0 {
		return // one gateway: its own job events already tell it when a slot is free
	}
	byUp := map[string]*Node{n.Upstream(): n}
	for _, s := range n.subs {
		byUp[s.Upstream()] = s
	}
	n.Exec.Sched.OnFree = func(up string) {
		if s := byUp[up]; s != nil && s.slotTelling.CompareAndSwap(false, true) {
			go s.tellSlots()
		}
	}
}

// tellSlots sends the counts of this session's gateway once. An error is left to the next heartbeat.
func (n *Node) tellSlots() {
	defer n.slotTelling.Store(false)
	n.mu.Lock()
	ok := n.registered && n.slotUpdates
	n.mu.Unlock()
	if !ok || n.stopping() {
		return
	}
	ld := n.Exec.Sched.Load(n.Upstream())
	_, _ = n.authed("/v1/node/events", map[string]any{"slot_update": map[string]any{
		"available_slots": ld.Available, "queued": ld.Queued, "standby": ld.Standby}})
}
