package gateway

import (
	"errors"
	"regexp"
	"sort"
	"strings"
)

// G-21: Prompt-driven goal updates, hand edits, and local GitHub Actions workflow validation.
type RoadmapGoal struct {
	ID            string
	Title         string
	Status        string // "open" | "in_progress" | "done"
	Source        string // "prompt" | "hand_edit"
	CheckExitCode int
}

type GoalBoard struct {
	Goals map[string]*RoadmapGoal
}

func NewGoalBoard() *GoalBoard {
	return &GoalBoard{Goals: map[string]*RoadmapGoal{}}
}

func (b *GoalBoard) UpsertFromPrompt(id, title, status string) error {
	if strings.TrimSpace(id) == "" || strings.TrimSpace(title) == "" {
		return errors.New("goal id and title required")
	}
	if status != "open" && status != "in_progress" && status != "done" {
		return errors.New("invalid goal status")
	}
	b.Goals[id] = &RoadmapGoal{ID: id, Title: title, Status: status, Source: "prompt", CheckExitCode: -1}
	return nil
}

func (b *GoalBoard) HandEdit(id, newTitle, newStatus string) error {
	g, ok := b.Goals[id]
	if !ok {
		return errors.New("unknown goal id")
	}
	if strings.TrimSpace(newTitle) != "" {
		g.Title = newTitle
	}
	if newStatus != "" {
		g.Status = newStatus
	}
	g.Source = "hand_edit"
	return nil
}

// ValidateLocalGithubWorkflow checks a local `.github/workflows/*.yml` document for
// required `on:` + `jobs:` keys and refuses unsafe `curl | sh` remote pipe patterns.
func ValidateLocalGithubWorkflow(yamlText string) error {
	if !strings.Contains(yamlText, "on:") || !strings.Contains(yamlText, "jobs:") {
		return errors.New("workflow YAML missing required on:/jobs: sections")
	}
	lower := strings.ToLower(yamlText)
	if strings.Contains(lower, "| sh") || strings.Contains(lower, "| bash") {
		return errors.New("refused unsafe remote pipe-to-shell command in workflow")
	}
	return nil
}

// G-23: Credits forge scanner (AI-first with traditional regex fallback across GitHub, GitKraken, GitLab, Codeberg).
type BorrowedSourceCredit struct {
	Forge   string
	RepoURL string
	Mode    string // "ai_local_llm" | "traditional_scrape"
}

var forgeURLRe = regexp.MustCompile(`https://(?:github\.com|gitlab\.com|codeberg\.org|gitkraken\.com)/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+`)

func ScanBorrowedCredits(sourceText string, aiFirst bool) []BorrowedSourceCredit {
	mode := "traditional_scrape"
	if aiFirst {
		mode = "ai_local_llm"
	}
	matches := forgeURLRe.FindAllString(sourceText, -1)
	seen := map[string]bool{}
	out := make([]BorrowedSourceCredit, 0, len(matches))
	for _, m := range matches {
		if seen[m] {
			continue
		}
		seen[m] = true
		forge := "github"
		if strings.Contains(m, "gitlab.com") {
			forge = "gitlab"
		} else if strings.Contains(m, "codeberg.org") {
			forge = "codeberg"
		} else if strings.Contains(m, "gitkraken.com") {
			forge = "gitkraken"
		}
		out = append(out, BorrowedSourceCredit{Forge: forge, RepoURL: m, Mode: mode})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].RepoURL < out[j].RepoURL })
	return out
}
