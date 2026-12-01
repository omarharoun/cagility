// SPDX-License-Identifier: Apache-2.0

package prbot

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	defaultPRCommitMessage = "fix(tls): prefer hybrid X25519MLKEM768 in CurvePreferences"
)

type prBundle struct {
	PlanID        string    `json:"planId"`
	Adapter       string    `json:"adapter"`
	AssetID       string    `json:"assetId"`
	Target        string    `json:"target"`
	Title         string    `json:"title"`
	Body          string    `json:"body"`
	BaseBranch    string    `json:"baseBranch,omitempty"`
	Branch        string    `json:"branch"`
	Commit        string    `json:"commit,omitempty"`
	DesiredGroups []string  `json:"desiredGroups"`
	Files         []string  `json:"files"`
	PatchFile     string    `json:"patchFile"`
	Diff          string    `json:"diff"`
	CreatedAt     time.Time `json:"createdAt"`
}

func isValidBranchName(name string) bool {
	if name == "" || strings.HasPrefix(name, "-") || strings.Contains(name, "..") {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') ||
			c == '/' || c == '-' || c == '_' || c == '.' {
			continue
		}
		return false
	}
	return true
}

func hasGitRepo(repoDir string) bool {
	if strings.TrimSpace(repoDir) == "" {
		return false
	}
	_, err := os.Stat(filepath.Join(repoDir, ".git"))
	return err == nil
}

func runGit(ctx context.Context, repoDir string, args ...string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // binary is fixed literal "git" and args are validated internal parameters
	cmd.Dir = repoDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		errMsg := strings.TrimSpace(stderr.String())
		if errMsg == "" {
			errMsg = strings.TrimSpace(stdout.String())
		}
		return "", fmt.Errorf("git %s: %w (%s)", strings.Join(args, " "), err, errMsg)
	}
	return strings.TrimSpace(stdout.String()), nil
}

func gitCurrentBranch(ctx context.Context, repoDir string) (string, error) {
	return runGit(ctx, repoDir, "rev-parse", "--abbrev-ref", "HEAD")
}

func gitCurrentCommit(ctx context.Context, repoDir string) (string, error) {
	return runGit(ctx, repoDir, "rev-parse", "HEAD")
}

func gitBranchExists(ctx context.Context, repoDir, branch string) bool {
	if !isValidBranchName(branch) {
		return false
	}
	_, err := runGit(ctx, repoDir, "show-ref", "--verify", "--quiet", "refs/heads/"+branch)
	return err == nil
}

func gitStatusPaths(ctx context.Context, repoDir string, relPaths []string) (string, error) {
	args := []string{"status", "--porcelain", "--"}
	args = append(args, relPaths...)
	return runGit(ctx, repoDir, args...)
}

func gitShowFile(ctx context.Context, repoDir, ref, relPath string) (string, error) {
	cmd := exec.CommandContext(ctx, "git", "show", ref+":"+relPath) //nolint:gosec // binary is fixed literal "git" and ref/path are validated
	cmd.Dir = repoDir
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("git show %s:%s: %w (%s)", ref, relPath, err, strings.TrimSpace(stderr.String()))
	}
	return stdout.String(), nil
}

func gitEnsureAuthorAndCommit(ctx context.Context, repoDir string, relPaths []string, message string) (string, error) {
	addArgs := []string{"add", "--"}
	addArgs = append(addArgs, relPaths...)
	if _, err := runGit(ctx, repoDir, addArgs...); err != nil {
		return "", err
	}

	userName, _ := runGit(ctx, repoDir, "config", "user.name")
	userEmail, _ := runGit(ctx, repoDir, "config", "user.email")

	var commitArgs []string
	if strings.TrimSpace(userName) == "" {
		commitArgs = append(commitArgs, "-c", "user.name=cagility-pr-bot")
	}
	if strings.TrimSpace(userEmail) == "" {
		commitArgs = append(commitArgs, "-c", "user.email=pr-bot@cagility.local")
	}
	commitArgs = append(commitArgs, "commit", "-m", message)

	if _, err := runGit(ctx, repoDir, commitArgs...); err != nil {
		return "", err
	}
	return gitCurrentCommit(ctx, repoDir)
}

func writePRArtifacts(outputDir string, bundle prBundle) ([]string, bool, error) {
	if strings.TrimSpace(outputDir) == "" {
		return nil, false, nil
	}
	if err := os.MkdirAll(outputDir, 0o750); err != nil {
		return nil, false, fmt.Errorf("create output directory %q: %w", outputDir, err)
	}

	patchName := bundle.PlanID + ".patch"
	patchPath := filepath.Join(outputDir, patchName)
	bundle.PatchFile = patchName
	bundlePath := filepath.Join(outputDir, "pr-bundle.json")

	bundleBytes, err := json.MarshalIndent(bundle, "", "  ")
	if err != nil {
		return nil, false, fmt.Errorf("marshal pr-bundle.json: %w", err)
	}
	bundleBytes = append(bundleBytes, '\n')
	patchBytes := []byte(bundle.Diff)

	existingPatch, patchErr := os.ReadFile(patchPath)    //nolint:gosec // path constructed from outputDir and validated plan ID
	existingBundle, bundleErr := os.ReadFile(bundlePath) //nolint:gosec // path constructed from outputDir
	if patchErr == nil && bundleErr == nil &&
		bytes.Equal(existingPatch, patchBytes) &&
		bytes.Equal(existingBundle, bundleBytes) {
		return []string{patchPath, bundlePath}, false, nil
	}

	if err := os.WriteFile(patchPath, patchBytes, 0o600); err != nil {
		return nil, false, fmt.Errorf("write patch file %q: %w", patchPath, err)
	}
	if err := os.WriteFile(bundlePath, bundleBytes, 0o600); err != nil {
		return nil, false, fmt.Errorf("write pr-bundle.json %q: %w", bundlePath, err)
	}
	return []string{patchPath, bundlePath}, true, nil
}

func removeArtifactFiles(paths []string) error {
	for _, p := range paths {
		if strings.TrimSpace(p) == "" {
			continue
		}
		if err := os.Remove(p); err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("remove artifact %q: %w", p, err)
		}
	}
	return nil
}
