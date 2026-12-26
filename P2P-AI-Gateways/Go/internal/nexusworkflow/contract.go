// Package nexusworkflow keeps the gateway's internal import stable while sharing
// the exact workflow-v1 validator with worker nodes. Validation is not authorization:
// the gateway binds identity and policy, and each worker still applies local policy.
package nexusworkflow

import shared "github.com/shatoshinakamoto/p2p-ai-nodes/go/workflowcontract"

const SchemaVersion = shared.SchemaVersion

type ResourceBudget = shared.ResourceBudget
type ArtifactRef = shared.ArtifactRef
type Task = shared.Task
type Job = shared.Job
type Event = shared.Event
type WorkerLease = shared.WorkerLease
type Approval = shared.Approval
type VerificationCheck = shared.VerificationCheck
type VerificationResult = shared.VerificationResult

func DecodeStrict[T any](raw []byte) (T, error)       { return shared.DecodeStrict[T](raw) }
func ValidateJob(j Job) error                         { return shared.ValidateJob(j) }
func ValidateBudget(b ResourceBudget) error           { return shared.ValidateBudget(b) }
func ValidateArtifact(a ArtifactRef) error            { return shared.ValidateArtifact(a) }
func ValidateEvent(e Event) error                     { return shared.ValidateEvent(e) }
func ValidateLease(l WorkerLease) error               { return shared.ValidateLease(l) }
func ValidateApproval(a Approval) error               { return shared.ValidateApproval(a) }
func ValidateVerification(v VerificationResult) error { return shared.ValidateVerification(v) }
func CanonicalCapabilities(values []string) []string  { return shared.CanonicalCapabilities(values) }
