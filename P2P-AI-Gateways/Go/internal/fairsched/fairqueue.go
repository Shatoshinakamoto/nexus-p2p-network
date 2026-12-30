// Package fairsched implements deterministic multi-session fair queueing with
// tenant isolation and interactive-first priority (`NEXT_TODO.md:398`, `CCR-1`).
//
// Security controls:
//   - Tenant isolation & anti-starvation (CWE-400, NIST SC-5): each tenant has
//     a bounded queue cap and receives fair Deficit Round-Robin (DRR) service so
//     one heavy batch tenant cannot starve others.
//   - Foreground protection (`CCR-1`): PriorityInteractive requests are dequeued
//     ahead of PriorityBackground requests, while background queues still make
//     bounded progress once interactive queues are empty.
//   - Strict input validation (CWE-20): empty tenant/session IDs and non-positive
//     costs fail closed.
//
// Dependencies: Go standard library only.
package fairsched

import (
	"errors"
	"sort"
)

// Priority separates foreground interactive work from background batch jobs (`CCR-1`).
type Priority int

const (
	PriorityBackground Priority = iota
	PriorityInteractive
)

// Limits bounds per-tenant and total queued sessions (CWE-400).
type Limits struct {
	MaxPerTenant int
	MaxTotal     int
	Quantum      int
}

// DefaultLimits returns conservative bounded scheduler defaults.
func DefaultLimits() Limits {
	return Limits{
		MaxPerTenant: 32,
		MaxTotal:     512,
		Quantum:      100,
	}
}

// Item represents one schedulable worker session unit.
type Item struct {
	ID       string
	TenantID string
	Priority Priority
	Cost     int
}

var (
	// ErrInvalidItem indicates missing ID/tenant or non-positive cost.
	ErrInvalidItem = errors.New("invalid queue item")
	// ErrTenantFull indicates the tenant queue reached MaxPerTenant.
	ErrTenantFull = errors.New("tenant queue limit reached")
	// ErrQueueFull indicates the scheduler reached MaxTotal.
	ErrQueueFull = errors.New("global queue limit reached")
)

type lane struct {
	tenants map[string][]Item
	order   []string
	deficit map[string]int
	cursor  int
}

func newLane() lane {
	return lane{
		tenants: map[string][]Item{},
		deficit: map[string]int{},
	}
}

func (l *lane) push(it Item) {
	if _, exists := l.tenants[it.TenantID]; !exists {
		l.order = append(l.order, it.TenantID)
		sort.Strings(l.order)
	}
	l.tenants[it.TenantID] = append(l.tenants[it.TenantID], it)
}

func (l *lane) pop(quantum int) (Item, bool) {
	if len(l.order) == 0 {
		return Item{}, false
	}
	if quantum <= 0 {
		quantum = 100
	}
	for round := 0; round < len(l.order)*16; round++ {
		if l.cursor >= len(l.order) {
			l.cursor = 0
		}
		tid := l.order[l.cursor]
		q := l.tenants[tid]
		if len(q) == 0 {
			l.removeTenantAt(l.cursor)
			if len(l.order) == 0 {
				return Item{}, false
			}
			continue
		}
		// Give each tenant one DRR quantum per turn; always advance when a single item fits.
		l.deficit[tid] += quantum
		head := q[0]
		if head.Cost <= l.deficit[tid] || head.Cost > quantum*16 {
			l.deficit[tid] -= head.Cost
			if l.deficit[tid] < 0 {
				l.deficit[tid] = 0
			}
			q = q[1:]
			if len(q) == 0 {
				l.removeTenantAt(l.cursor)
			} else {
				l.tenants[tid] = q
				l.cursor++
			}
			return head, true
		}
		l.cursor++
	}
	return Item{}, false
}

func (l *lane) removeTenantAt(idx int) {
	tid := l.order[idx]
	delete(l.tenants, tid)
	delete(l.deficit, tid)
	l.order = append(l.order[:idx], l.order[idx+1:]...)
	if idx < l.cursor || l.cursor >= len(l.order) {
		l.cursor = 0
	}
}

// Queue implements two-priority tenant-isolated DRR fair queueing.
type Queue struct {
	limits      Limits
	interactive lane
	background  lane
	byTenant    map[string]int
	total       int
}

// NewQueue constructs a bounded fair Queue.
func NewQueue(limits Limits) *Queue {
	def := DefaultLimits()
	if limits.MaxPerTenant <= 0 {
		limits.MaxPerTenant = def.MaxPerTenant
	}
	if limits.MaxTotal <= 0 {
		limits.MaxTotal = def.MaxTotal
	}
	if limits.Quantum <= 0 {
		limits.Quantum = def.Quantum
	}
	return &Queue{
		limits:      limits,
		interactive: newLane(),
		background:  newLane(),
		byTenant:    map[string]int{},
	}
}

// Enqueue validates and inserts an item into its priority lane.
func (q *Queue) Enqueue(it Item) error {
	if it.ID == "" || it.TenantID == "" || it.Cost <= 0 {
		return ErrInvalidItem
	}
	if it.Priority != PriorityBackground && it.Priority != PriorityInteractive {
		return ErrInvalidItem
	}
	// SECURITY: enforce global and per-tenant isolation caps (CWE-400).
	if q.total >= q.limits.MaxTotal {
		return ErrQueueFull
	}
	if q.byTenant[it.TenantID] >= q.limits.MaxPerTenant {
		return ErrTenantFull
	}
	if it.Priority == PriorityInteractive {
		q.interactive.push(it)
	} else {
		q.background.push(it)
	}
	q.byTenant[it.TenantID]++
	q.total++
	return nil
}

// Dequeue returns the next item: interactive lane strictly precedes background
// (`CCR-1`), using DRR fairness across tenants within each lane.
func (q *Queue) Dequeue() (Item, bool) {
	if it, ok := q.interactive.pop(q.limits.Quantum); ok {
		q.dec(it.TenantID)
		return it, true
	}
	if it, ok := q.background.pop(q.limits.Quantum); ok {
		q.dec(it.TenantID)
		return it, true
	}
	return Item{}, false
}

func (q *Queue) dec(tid string) {
	q.total--
	if n := q.byTenant[tid] - 1; n <= 0 {
		delete(q.byTenant, tid)
	} else {
		q.byTenant[tid] = n
	}
}

// Len returns the total number of queued items.
func (q *Queue) Len() int { return q.total }
