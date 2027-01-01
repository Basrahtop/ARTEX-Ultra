package patch

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestValidateBranchNameAndSlug(t *testing.T) {
	for _, bad := range []string{
		"",
		"main",
		"MAIN",
		"master",
		"HEAD",
		"develop",
		"release",
		"-evil",
		"refs/heads/foo",
		"feat/../escape",
		"feat//double",
		"feat/branch.lock",
		"feat with spaces",
	} {
		if _, err := ValidateBranchName(bad); err == nil {
			t.Errorf("expected ValidateBranchName(%q) to fail", bad)
		}
	}

	for _, good := range []string{
		"artex/patch/gemini-helium/patch-1",
		"eval/gemini-4-neon/fix-sqli",
		"fix/cwe-89-auth-query",
	} {
		if got, err := ValidateBranchName(good); err != nil || got != good {
			t.Errorf("ValidateBranchName(%q) = (%q, %v), want valid", good, got, err)
		}
	}

	if got := SanitizeBranchSlug("Google Gemini 4 Neon / CWE-89!"); got != "google-gemini-4-neon-cwe-89" {
		t.Errorf("SanitizeBranchSlug = %q, want google-gemini-4-neon-cwe-89", got)
	}
}

func TestApplyPatchToNewBranchLeavesMainUntouched(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not installed")
	}

	repo := t.TempDir()
	runGit := func(args ...string) string {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", repo}, args...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("git %v failed: %v\n%s", args, err, string(out))
		}
		return strings.TrimSpace(string(out))
	}

	runGit("init", "-b", "main")
	runGit("config", "user.email", "dev@example.com")
	runGit("config", "user.name", "Dev")

	origContent := "package sample\n\nfunc Safe() bool {\n\treturn false\n}\n"
	if err := os.WriteFile(filepath.Join(repo, "sample.go"), []byte(origContent), 0o644); err != nil {
		t.Fatal(err)
	}
	runGit("add", "sample.go")
	runGit("commit", "-m", "initial commit")
	mainSHA := runGit("rev-parse", "HEAD")

	diff := `--- a/sample.go
+++ b/sample.go
@@ -1,5 +1,5 @@
 package sample
 
 func Safe() bool {
-	return false
+	return true
 }
`
	res, err := ApplyPatchToNewBranch(context.Background(), ApplyBranchRequest{
		RepoDir:       repo,
		UnifiedDiff:   diff,
		BaseRef:       "main",
		BranchName:    "artex/patch/gemini-helium/fix-1",
		CommitMessage: "fix(security): return true in Safe()",
	})
	if err != nil {
		t.Fatalf("ApplyPatchToNewBranch failed: %v", err)
	}
	if res.BranchName != "artex/patch/gemini-helium/fix-1" {
		t.Fatalf("branch = %q", res.BranchName)
	}
	if res.BaseCommitSHA != mainSHA {
		t.Fatalf("base SHA = %q, want %q", res.BaseCommitSHA, mainSHA)
	}
	if res.CommitSHA == "" || res.CommitSHA == mainSHA {
		t.Fatalf("expected new distinct commit SHA, got %q", res.CommitSHA)
	}

	// Verify live repo is still on main at original SHA with untouched file.
	if gotBranch := runGit("branch", "--show-current"); gotBranch != "main" {
		t.Fatalf("live repo branch changed to %q, want main", gotBranch)
	}
	if gotSHA := runGit("rev-parse", "HEAD"); gotSHA != mainSHA {
		t.Fatalf("live repo HEAD changed to %q, want %q", gotSHA, mainSHA)
	}
	liveBytes, err := os.ReadFile(filepath.Join(repo, "sample.go"))
	if err != nil {
		t.Fatal(err)
	}
	if string(liveBytes) != origContent {
		t.Fatalf("live working tree file was mutated:\n%s", string(liveBytes))
	}

	// Verify the new branch contains the patched file.
	branchContent := runGit("show", res.BranchName+":sample.go")
	if !strings.Contains(branchContent, "return true") {
		t.Fatalf("patched content missing on new branch:\n%s", branchContent)
	}

	// Verify duplicate branch export is rejected.
	if _, err := ApplyPatchToNewBranch(context.Background(), ApplyBranchRequest{
		RepoDir:     repo,
		UnifiedDiff: diff,
		BaseRef:     "main",
		BranchName:  "artex/patch/gemini-helium/fix-1",
	}); err == nil {
		t.Fatal("expected duplicate branch export to fail")
	}

	// Verify failed patch application rolls back cleanly without leaving a stray branch.
	badDiff := `--- a/sample.go
+++ b/sample.go
@@ -1,3 +1,3 @@
-this line does not exist
+replacement
`
	if _, err := ApplyPatchToNewBranch(context.Background(), ApplyBranchRequest{
		RepoDir:     repo,
		UnifiedDiff: badDiff,
		BaseRef:     "main",
		BranchName:  "artex/patch/gemini-4-neon/bad-1",
	}); err == nil {
		t.Fatal("expected non-applying diff to fail")
	}
	branches := runGit("branch", "--list", "artex/patch/gemini-4-neon/bad-1")
	if branches != "" {
		t.Fatalf("failed export left behind branch: %q", branches)
	}
}
