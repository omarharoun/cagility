// SPDX-License-Identifier: Apache-2.0

// Package prbot implements the cagility v0.5 pr-bot adapter for discovering and
// updating hardcoded classical CurvePreferences in Go TLS configurations.
package prbot

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/compat"
)

const (
	// AdapterName is the registered name of the pr-bot adapter.
	AdapterName = "pr-bot"

	// DefaultBranchName is the deterministic git branch created in ModePR.
	DefaultBranchName = "cagility/pq-curvepreferences"
)

// Option configures a pr-bot Adapter instance.
type Option func(*Adapter)

// Adapter discovers and remediates hardcoded classical CurvePreferences in Go codebases.
type Adapter struct {
	allowDirect bool
	compatReg   *compat.Registry
	now         func() time.Time
	repoDir     string
	cbomPath    string
	branchName  string
	outputDir   string
}

// New constructs a pr-bot Adapter configured with opts.
func New(opts ...Option) *Adapter {
	a := &Adapter{
		now:        func() time.Time { return time.Now().UTC() },
		branchName: DefaultBranchName,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// WithAllowDirect controls whether ModeDirect is permitted when an Approver is provided.
func WithAllowDirect(allow bool) Option {
	return func(a *Adapter) {
		a.allowDirect = allow
	}
}

// WithCompatRegistry overrides the compatibility registry used by Plan.
func WithCompatRegistry(reg *compat.Registry) Option {
	return func(a *Adapter) {
		a.compatReg = reg
	}
}

// WithClock overrides the clock used for Receipt and PR bundle timestamps.
func WithClock(now func() time.Time) Option {
	return func(a *Adapter) {
		if now != nil {
			a.now = now
		}
	}
}

// WithRepoDir sets a default repository directory for Discover, Plan, Apply, and Rollback.
func WithRepoDir(dir string) Option {
	return func(a *Adapter) {
		a.repoDir = strings.TrimSpace(dir)
	}
}

// WithCBOMPath sets a default CycloneDX CBOM JSON file path for Discover.
func WithCBOMPath(path string) Option {
	return func(a *Adapter) {
		a.cbomPath = strings.TrimSpace(path)
	}
}

// WithBranchName overrides the deterministic git branch name used in ModePR.
func WithBranchName(branch string) Option {
	return func(a *Adapter) {
		if trimmed := strings.TrimSpace(branch); trimmed != "" {
			a.branchName = trimmed
		}
	}
}

// WithOutputDir sets a default directory for pr-bundle.json and patch artifacts.
func WithOutputDir(dir string) Option {
	return func(a *Adapter) {
		a.outputDir = strings.TrimSpace(dir)
	}
}

// Name returns the adapter name ("pr-bot").
func (a *Adapter) Name() string {
	return AdapterName
}

// Discover inspects a CycloneDX CBOM JSON file (when specified) and/or scans Go files
// under the configured repository directory for hardcoded CurvePreferences lacking hybrid groups.
func (a *Adapter) Discover(ctx context.Context, scope adapter.Scope) ([]adapter.Asset, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	cbomPath := firstNonEmpty(
		scope.Metadata["cbomPath"],
		scope.Metadata["cbom"],
		a.cbomPath,
	)

	var scanDirs []string
	var explicitGoFiles []string
	for _, p := range scope.Paths {
		trimmed := strings.TrimSpace(p)
		if trimmed == "" {
			continue
		}
		if strings.EqualFold(filepath.Ext(trimmed), ".json") {
			if cbomPath == "" {
				cbomPath = trimmed
			}
			continue
		}
		info, err := os.Stat(trimmed)
		if err != nil {
			return nil, fmt.Errorf("stat scope path %q: %w", trimmed, err)
		}
		if info.IsDir() {
			scanDirs = append(scanDirs, trimmed)
		} else if filepath.Ext(trimmed) == ".go" {
			explicitGoFiles = append(explicitGoFiles, trimmed)
		}
	}

	repoDir := firstNonEmpty(
		scope.Metadata["repoDir"],
		scope.Metadata["repo"],
		a.repoDir,
	)
	if repoDir == "" {
		switch {
		case len(scanDirs) > 0:
			repoDir = findRepoRoot(scanDirs[0])
		case len(explicitGoFiles) > 0:
			repoDir = findRepoRoot(explicitGoFiles[0])
		case cbomPath != "":
			candidate := findRepoRoot(filepath.Dir(cbomPath))
			if hasGoModOrGit(candidate) {
				repoDir = candidate
			}
		}
	}
	if repoDir != "" {
		abs, err := filepath.Abs(repoDir)
		if err != nil {
			return nil, fmt.Errorf("resolve repo dir %q: %w", repoDir, err)
		}
		repoDir = abs
		if len(scanDirs) == 0 && len(explicitGoFiles) == 0 && cbomPath == "" {
			scanDirs = append(scanDirs, repoDir)
		} else if len(scanDirs) == 0 && len(explicitGoFiles) == 0 {
			// When both repoDir and cbomPath are provided, also scan repoDir for any additional findings.
			scanDirs = append(scanDirs, repoDir)
		}
	}

	if repoDir == "" && cbomPath == "" && len(scanDirs) == 0 && len(explicitGoFiles) == 0 {
		return nil, fmt.Errorf("pr-bot discover requires a repository directory, Go paths, or a CBOM file")
	}

	candidateFiles := make(map[string]candidateFile)
	cbomMeta := make(map[string]codeOccurrence)

	if cbomPath != "" {
		resolvedCBOM := resolveCBOMPath(cbomPath, repoDir)
		occurrences, err := parseCBOMOccurrences(resolvedCBOM)
		if err != nil {
			return nil, err
		}
		baseDir := repoDir
		if baseDir == "" {
			baseDir = filepath.Dir(resolvedCBOM)
		}
		for _, occ := range occurrences {
			if filepath.Ext(occ.Location) != ".go" {
				continue
			}
			absPath, relPath, err := resolveWithinRepo(baseDir, occ.Location)
			if err != nil {
				return nil, fmt.Errorf("cbom occurrence %q: %w", occ.Location, err)
			}
			if _, statErr := os.Stat(absPath); statErr != nil {
				if os.IsNotExist(statErr) {
					continue
				}
				return nil, fmt.Errorf("stat cbom occurrence %q: %w", absPath, statErr)
			}
			if _, seen := cbomMeta[absPath]; !seen {
				cbomMeta[absPath] = occ
			}
			candidateFiles[absPath] = candidateFile{
				absPath:  absPath,
				relPath:  relPath,
				fromCBOM: true,
			}
		}
	}

	for _, filePath := range explicitGoFiles {
		absPath, err := filepath.Abs(filePath)
		if err != nil {
			return nil, fmt.Errorf("resolve file %q: %w", filePath, err)
		}
		relPath := filepath.ToSlash(filePath)
		if repoDir != "" {
			resolvedAbs, resolvedRel, err := resolveWithinRepo(repoDir, absPath)
			if err != nil {
				return nil, err
			}
			absPath = resolvedAbs
			relPath = resolvedRel
		}
		existing := candidateFiles[absPath]
		existing.absPath = absPath
		existing.relPath = relPath
		existing.fromAST = true
		candidateFiles[absPath] = existing
	}

	for _, dir := range scanDirs {
		if err := walkGoFiles(ctx, dir, repoDir, candidateFiles); err != nil {
			return nil, err
		}
	}

	modCache := make(map[string]goModInfo)
	var assets []adapter.Asset
	for absPath, cand := range candidateFiles {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		src, err := os.ReadFile(absPath) //nolint:gosec // absPath is validated within repoDir/scope
		if err != nil {
			return nil, fmt.Errorf("read go file %q: %w", absPath, err)
		}
		scanRes, err := scanGoSource(absPath, src)
		if err != nil {
			return nil, err
		}
		if len(scanRes.Occurrences) == 0 {
			continue
		}

		var nonHybridLines []string
		var primaryLine int
		var currentGroups []string
		seenGroups := make(map[string]struct{})
		for _, occ := range scanRes.Occurrences {
			if occ.HasHybrid {
				continue
			}
			if primaryLine == 0 {
				primaryLine = occ.Line
			}
			nonHybridLines = append(nonHybridLines, strconv.Itoa(occ.Line))
			for _, g := range occ.Groups {
				if _, ok := seenGroups[g]; !ok {
					seenGroups[g] = struct{}{}
					currentGroups = append(currentGroups, g)
				}
			}
		}
		if len(nonHybridLines) == 0 {
			continue
		}

		effectiveRepo := repoDir
		if effectiveRepo == "" {
			effectiveRepo = findRepoRoot(absPath)
		}
		modInfo, cached := modCache[effectiveRepo]
		if !cached {
			loaded, _, modErr := readGoModInfo(effectiveRepo)
			if modErr != nil {
				return nil, modErr
			}
			modInfo = loaded
			modCache[effectiveRepo] = modInfo
		}

		relPath := cand.relPath
		if relPath == "" {
			if rel, relErr := filepath.Rel(effectiveRepo, absPath); relErr == nil {
				relPath = filepath.ToSlash(rel)
			} else {
				relPath = filepath.ToSlash(absPath)
			}
		}

		serviceName := modInfo.ModulePath
		if serviceName == "" {
			serviceName = filepath.Base(effectiveRepo)
		}

		sourceKind := "ast"
		occ, hasCBOM := cbomMeta[absPath]
		if hasCBOM && cand.fromAST {
			sourceKind = "cbom+ast"
		} else if hasCBOM {
			sourceKind = "cbom"
		}

		meta := map[string]string{
			"repoDir": effectiveRepo,
			"file":    relPath,
			"line":    strconv.Itoa(primaryLine),
			"lines":   strings.Join(nonHybridLines, ","),
			"source":  sourceKind,
		}
		if modInfo.ModulePath != "" {
			meta["module"] = modInfo.ModulePath
		}
		if hasCBOM {
			meta["cbomPath"] = cbomPath
			if occ.Line > 0 {
				meta["cbomLine"] = strconv.Itoa(occ.Line)
			}
			if occ.ComponentName != "" {
				meta["cbomComponent"] = occ.ComponentName
			}
			if occ.ComponentBOMRef != "" {
				meta["cbomBomRef"] = occ.ComponentBOMRef
			}
		}

		var labels map[string]string
		if len(scope.Labels) > 0 {
			labels = make(map[string]string, len(scope.Labels))
			for k, v := range scope.Labels {
				labels[k] = v
			}
		}

		assets = append(assets, adapter.Asset{
			ID:               fmt.Sprintf("%s:%s", AdapterName, relPath),
			Adapter:          AdapterName,
			Kind:             "go-tls-config",
			Target:           relPath,
			Namespace:        strings.TrimSpace(scope.Metadata["namespace"]),
			Service:          serviceName,
			Labels:           labels,
			Component:        "go",
			ComponentVersion: modInfo.GoVersion,
			CurrentGroups:    currentGroups,
			Location:         fmt.Sprintf("%s:%d", relPath, primaryLine),
			Metadata:         meta,
		})
	}

	sort.Slice(assets, func(i, j int) bool {
		if assets[i].Location != assets[j].Location {
			return assets[i].Location < assets[j].Location
		}
		return assets[i].ID < assets[j].ID
	})

	return assets, nil
}

// Plan validates Go version compatibility and computes a pure AST-based diff for CurvePreferences.
// Plan never writes to disk or modifies git state.
func (a *Adapter) Plan(ctx context.Context, desired adapter.Desired) (adapter.Plan, error) {
	if err := ctx.Err(); err != nil {
		return adapter.Plan{}, err
	}

	mode := adapter.EffectiveMode(desired.Mode)
	if mode != adapter.ModePR && mode != adapter.ModeDirect {
		return adapter.Plan{}, fmt.Errorf("unsupported apply mode %q", desired.Mode)
	}

	repoDir := firstNonEmpty(desired.Asset.Metadata["repoDir"], a.repoDir)
	relPath := firstNonEmpty(desired.Asset.Metadata["file"], desired.Asset.Target)
	if strings.TrimSpace(relPath) == "" {
		return adapter.Plan{}, fmt.Errorf("asset file path is required")
	}

	var absPath, cleanRel string
	if repoDir != "" {
		var err error
		absPath, cleanRel, err = resolveWithinRepo(repoDir, relPath)
		if err != nil {
			return adapter.Plan{}, err
		}
		absRepo, err := filepath.Abs(repoDir)
		if err != nil {
			return adapter.Plan{}, fmt.Errorf("resolve repo dir %q: %w", repoDir, err)
		}
		repoDir = absRepo
	} else {
		var absErr error
		absPath, absErr = filepath.Abs(filepath.Clean(relPath))
		if absErr != nil {
			return adapter.Plan{}, fmt.Errorf("resolve file %q: %w", relPath, absErr)
		}
		repoDir = findRepoRoot(absPath)
		if rel, relErr := filepath.Rel(repoDir, absPath); relErr == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			cleanRel = filepath.ToSlash(rel)
		} else {
			cleanRel = filepath.ToSlash(filepath.Base(absPath))
		}
	}

	desiredSpecs, desiredNames, err := resolveDesiredGroups(desired.Groups, desired.KeepFallback)
	if err != nil {
		return adapter.Plan{}, err
	}

	goVersion := strings.TrimSpace(desired.Asset.ComponentVersion)
	if goVersion == "" {
		modInfo, _, modErr := readGoModInfo(repoDir)
		if modErr != nil {
			return adapter.Plan{}, modErr
		}
		goVersion = modInfo.GoVersion
	}

	prechecks, err := a.checkCompat(goVersion, desiredNames, desired.AllowUnknownVersions)
	if err != nil {
		return adapter.Plan{}, err
	}
	prechecks = append(prechecks, adapter.Precheck{
		Kind:        "ci",
		Description: "Verify go vet ./... and go test ./... pass on the updated CurvePreferences",
		Required:    true,
	})

	beforeBytes, err := os.ReadFile(absPath) //nolint:gosec // absPath validated within repoDir
	if err != nil {
		return adapter.Plan{}, fmt.Errorf("read go file %q: %w", absPath, err)
	}

	afterBytes, changed, err := rewriteCurvePreferences(absPath, beforeBytes, desiredSpecs)
	if err != nil {
		return adapter.Plan{}, err
	}

	beforeStr := string(beforeBytes)
	afterStr := string(afterBytes)
	var changes []adapter.Change
	var fullDiff string
	if changed && beforeStr != afterStr {
		diff := adapter.UnifiedDiff(cleanRel, beforeStr, afterStr)
		if diff != "" {
			changes = []adapter.Change{
				{
					Path:   cleanRel,
					Before: beforeStr,
					After:  afterStr,
					Diff:   diff,
				},
			}
			fullDiff = diff
		}
	}

	assetID := strings.TrimSpace(desired.Asset.ID)
	if assetID == "" {
		assetID = fmt.Sprintf("%s:%s", AdapterName, cleanRel)
	}
	target := strings.TrimSpace(desired.Asset.Target)
	if target == "" {
		target = cleanRel
	}

	branchName := firstNonEmpty(desired.Asset.Metadata["branch"], a.branchName, DefaultBranchName)
	outputDir := firstNonEmpty(desired.OutputDir, a.outputDir)

	meta := map[string]string{
		"repoDir":      repoDir,
		"file":         cleanRel,
		"goVersion":    goVersion,
		"branch":       branchName,
		"keepFallback": strconv.FormatBool(desired.KeepFallback),
	}
	if outputDir != "" {
		meta["outputDir"] = outputDir
	}

	riskLevel := "low"
	if !desired.KeepFallback {
		riskLevel = "medium"
	}

	planID := computePlanID(assetID, desiredNames, mode, fullDiff)

	return adapter.Plan{
		ID:                   planID,
		Adapter:              AdapterName,
		AssetID:              assetID,
		Target:               target,
		Mode:                 mode,
		Approver:             strings.TrimSpace(desired.Approver),
		DesiredGroups:        desiredNames,
		Changes:              changes,
		Diff:                 fullDiff,
		RiskLevel:            riskLevel,
		Prechecks:            prechecks,
		RollbackSummary:      fmt.Sprintf("Restore %s byte-for-byte and delete branch %s if created", cleanRel, branchName),
		AllowUnknownVersions: desired.AllowUnknownVersions,
		Metadata:             meta,
	}, nil
}

// Apply executes plan in ModePR (default) or ModeDirect (requires allowDirect + Approver).
// Apply is idempotent and records exact prior state for Rollback.
func (a *Adapter) Apply(ctx context.Context, plan adapter.Plan) (adapter.Receipt, error) {
	if err := ctx.Err(); err != nil {
		return adapter.Receipt{}, err
	}

	if err := adapter.ValidateApplyAuth(plan.Mode, plan.Approver, a.allowDirect); err != nil {
		return adapter.Receipt{}, err
	}
	if plan.Adapter != "" && plan.Adapter != AdapterName {
		return adapter.Receipt{}, fmt.Errorf("plan adapter %q does not match %q", plan.Adapter, AdapterName)
	}

	mode := adapter.EffectiveMode(plan.Mode)
	repoDir := firstNonEmpty(plan.Metadata["repoDir"], a.repoDir)
	outputDir := firstNonEmpty(plan.Metadata["outputDir"], a.outputDir)
	branchName := firstNonEmpty(plan.Metadata["branch"], a.branchName, DefaultBranchName)

	receipt := adapter.Receipt{
		ID:         computeReceiptID(plan.ID, mode),
		PlanID:     plan.ID,
		Adapter:    AdapterName,
		AssetID:    plan.AssetID,
		Target:     plan.Target,
		Mode:       mode,
		Approver:   strings.TrimSpace(plan.Approver),
		AppliedAt:  a.now().UTC(),
		PriorState: make(map[string]string),
		NewState:   make(map[string]string),
		Metadata: map[string]string{
			"repoDir": repoDir,
		},
	}
	if outputDir != "" {
		receipt.Metadata["outputDir"] = outputDir
	}

	if len(plan.Changes) == 0 {
		receipt.Changed = false
		return receipt, nil
	}
	if strings.TrimSpace(repoDir) == "" {
		return adapter.Receipt{}, fmt.Errorf("plan metadata missing repoDir")
	}

	switch mode {
	case adapter.ModeDirect:
		return a.applyDirect(ctx, plan, repoDir, receipt)
	case adapter.ModePR:
		return a.applyPR(ctx, plan, repoDir, branchName, outputDir, receipt)
	default:
		return adapter.Receipt{}, fmt.Errorf("unsupported apply mode %q", mode)
	}
}

func (a *Adapter) applyDirect(ctx context.Context, plan adapter.Plan, repoDir string, receipt adapter.Receipt) (adapter.Receipt, error) {
	if err := ctx.Err(); err != nil {
		return adapter.Receipt{}, err
	}

	type pendingWrite struct {
		absPath  string
		relPath  string
		orig     []byte
		after    []byte
		perm     fs.FileMode
		unchange bool
	}

	writes := make([]pendingWrite, 0, len(plan.Changes))
	allApplied := true
	for _, ch := range plan.Changes {
		absPath, cleanRel, err := resolveWithinRepo(repoDir, ch.Path)
		if err != nil {
			return adapter.Receipt{}, err
		}
		info, err := os.Stat(absPath)
		if err != nil {
			return adapter.Receipt{}, fmt.Errorf("stat %q: %w", absPath, err)
		}
		curBytes, err := os.ReadFile(absPath) //nolint:gosec // absPath validated within repoDir
		if err != nil {
			return adapter.Receipt{}, fmt.Errorf("read %q: %w", absPath, err)
		}
		curStr := string(curBytes)
		if curStr == ch.After {
			writes = append(writes, pendingWrite{
				absPath:  absPath,
				relPath:  cleanRel,
				orig:     curBytes,
				after:    []byte(ch.After),
				perm:     info.Mode().Perm(),
				unchange: true,
			})
			continue
		}
		allApplied = false
		if curStr != ch.Before {
			return adapter.Receipt{}, fmt.Errorf("file %q modified since plan was created", cleanRel)
		}
		writes = append(writes, pendingWrite{
			absPath: absPath,
			relPath: cleanRel,
			orig:    curBytes,
			after:   []byte(ch.After),
			perm:    info.Mode().Perm(),
		})
	}

	if allApplied {
		receipt.Changed = false
		return receipt, nil
	}

	for _, w := range writes {
		if w.unchange {
			continue
		}
		receipt.PriorState["file:"+w.relPath] = string(w.orig)
		receipt.PriorState["mode:"+w.relPath] = fmt.Sprintf("%04o", w.perm)
		if err := os.WriteFile(w.absPath, w.after, w.perm); err != nil {
			return adapter.Receipt{}, fmt.Errorf("write %q: %w", w.absPath, err)
		}
		receipt.NewState["file:"+w.relPath] = string(w.after)
	}

	receipt.Changed = true
	return receipt, nil
}

func (a *Adapter) applyPR(ctx context.Context, plan adapter.Plan, repoDir, branchName, outputDir string, receipt adapter.Receipt) (adapter.Receipt, error) {
	if !isValidBranchName(branchName) {
		return adapter.Receipt{}, fmt.Errorf("invalid PR branch name %q", branchName)
	}

	if !hasGitRepo(repoDir) {
		return a.applyNonGitPR(plan, branchName, outputDir, receipt)
	}

	relPaths := make([]string, 0, len(plan.Changes))
	for _, ch := range plan.Changes {
		_, cleanRel, err := resolveWithinRepo(repoDir, ch.Path)
		if err != nil {
			return adapter.Receipt{}, err
		}
		relPaths = append(relPaths, cleanRel)
	}

	baseBranch, err := gitCurrentBranch(ctx, repoDir)
	if err != nil {
		return adapter.Receipt{}, err
	}
	baseCommit, err := gitCurrentCommit(ctx, repoDir)
	if err != nil {
		return adapter.Receipt{}, err
	}

	// Idempotency check if the deterministic PR branch already exists.
	if gitBranchExists(ctx, repoDir, branchName) {
		for i, ch := range plan.Changes {
			content, showErr := gitShowFile(ctx, repoDir, branchName, relPaths[i])
			if showErr != nil {
				return adapter.Receipt{}, fmt.Errorf("PR branch %q already exists and could not read %q: %w", branchName, relPaths[i], showErr)
			}
			if content != ch.After {
				return adapter.Receipt{}, fmt.Errorf("PR branch %q already exists with different contents for %q", branchName, relPaths[i])
			}
		}

		branchCommit, revErr := runGit(ctx, repoDir, "rev-parse", branchName)
		if revErr != nil {
			return adapter.Receipt{}, revErr
		}
		if outputDir != "" {
			bundle := buildPRBundle(plan, baseBranch, branchName, branchCommit, relPaths, a.now().UTC())
			artifacts, _, artErr := writePRArtifacts(outputDir, bundle)
			if artErr != nil {
				return adapter.Receipt{}, artErr
			}
			receipt.Artifacts = artifacts
		}
		receipt.Changed = false
		return receipt, nil
	}

	// Check if working tree files already match ch.After.
	allApplied := true
	type fileSnapshot struct {
		absPath string
		relPath string
		orig    []byte
		after   []byte
		perm    fs.FileMode
	}
	snapshots := make([]fileSnapshot, 0, len(plan.Changes))
	for i, ch := range plan.Changes {
		absPath, cleanRel, err := resolveWithinRepo(repoDir, ch.Path)
		if err != nil {
			return adapter.Receipt{}, err
		}
		info, err := os.Stat(absPath)
		if err != nil {
			return adapter.Receipt{}, fmt.Errorf("stat %q: %w", absPath, err)
		}
		origBytes, err := os.ReadFile(absPath) //nolint:gosec // absPath validated within repoDir
		if err != nil {
			return adapter.Receipt{}, fmt.Errorf("read %q: %w", absPath, err)
		}
		if string(origBytes) != ch.After {
			allApplied = false
			if string(origBytes) != ch.Before {
				return adapter.Receipt{}, fmt.Errorf("file %q modified since plan was created", relPaths[i])
			}
		}
		snapshots = append(snapshots, fileSnapshot{
			absPath: absPath,
			relPath: cleanRel,
			orig:    origBytes,
			after:   []byte(ch.After),
			perm:    info.Mode().Perm(),
		})
	}

	if allApplied {
		if outputDir != "" {
			bundle := buildPRBundle(plan, baseBranch, branchName, baseCommit, relPaths, a.now().UTC())
			artifacts, _, artErr := writePRArtifacts(outputDir, bundle)
			if artErr != nil {
				return adapter.Receipt{}, artErr
			}
			receipt.Artifacts = artifacts
		}
		receipt.Changed = false
		return receipt, nil
	}

	statusOut, err := gitStatusPaths(ctx, repoDir, relPaths)
	if err != nil {
		return adapter.Receipt{}, err
	}
	if statusOut != "" {
		return adapter.Receipt{}, fmt.Errorf("target files have uncommitted changes:\n%s", statusOut)
	}

	receipt.PriorState["git:baseBranch"] = baseBranch
	receipt.PriorState["git:baseCommit"] = baseCommit
	receipt.PriorState["git:prBranch"] = branchName
	receipt.PriorState["git:branchCreated"] = "true"
	for _, s := range snapshots {
		receipt.PriorState["file:"+s.relPath] = string(s.orig)
		receipt.PriorState["mode:"+s.relPath] = fmt.Sprintf("%04o", s.perm)
	}

	if _, err := runGit(ctx, repoDir, "checkout", "-b", branchName); err != nil {
		return adapter.Receipt{}, err
	}

	cleanupBranch := func() {
		for _, s := range snapshots {
			_ = os.WriteFile(s.absPath, s.orig, s.perm)
		}
		if baseBranch != "" && baseBranch != "HEAD" {
			_, _ = runGit(ctx, repoDir, "checkout", baseBranch)
		} else if baseCommit != "" {
			_, _ = runGit(ctx, repoDir, "checkout", baseCommit)
		}
		_, _ = runGit(ctx, repoDir, "branch", "-D", branchName)
	}

	for _, s := range snapshots {
		if err := os.WriteFile(s.absPath, s.after, s.perm); err != nil {
			cleanupBranch()
			return adapter.Receipt{}, fmt.Errorf("write %q: %w", s.absPath, err)
		}
		receipt.NewState["file:"+s.relPath] = string(s.after)
	}

	commitMsg := formatCommitMessage(plan.DesiredGroups)
	commitSHA, err := gitEnsureAuthorAndCommit(ctx, repoDir, relPaths, commitMsg)
	if err != nil {
		cleanupBranch()
		return adapter.Receipt{}, err
	}
	receipt.NewState["git:branch"] = branchName
	receipt.NewState["git:commit"] = commitSHA

	if outputDir != "" {
		bundle := buildPRBundle(plan, baseBranch, branchName, commitSHA, relPaths, receipt.AppliedAt)
		artifacts, _, artErr := writePRArtifacts(outputDir, bundle)
		if artErr != nil {
			cleanupBranch()
			return adapter.Receipt{}, artErr
		}
		receipt.Artifacts = artifacts
	}

	receipt.Changed = true
	return receipt, nil
}

func (a *Adapter) applyNonGitPR(plan adapter.Plan, branchName, outputDir string, receipt adapter.Receipt) (adapter.Receipt, error) {
	if strings.TrimSpace(outputDir) == "" {
		return adapter.Receipt{}, fmt.Errorf("non-git target requires OutputDir in ModePR")
	}

	relPaths := make([]string, 0, len(plan.Changes))
	for _, ch := range plan.Changes {
		relPaths = append(relPaths, filepath.ToSlash(ch.Path))
	}

	bundle := buildPRBundle(plan, "", branchName, "", relPaths, receipt.AppliedAt)
	artifacts, wrote, err := writePRArtifacts(outputDir, bundle)
	if err != nil {
		return adapter.Receipt{}, err
	}

	receipt.Artifacts = artifacts
	receipt.PriorState["nonGit"] = "true"
	receipt.NewState["prBranch"] = branchName
	receipt.Changed = wrote
	return receipt, nil
}

// Rollback restores exact prior file contents byte-for-byte, removes any created PR branch,
// resets the base branch cleanly, and removes generated PR bundle artifacts.
func (a *Adapter) Rollback(ctx context.Context, r adapter.Receipt) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !r.Changed {
		return nil
	}

	repoDir := firstNonEmpty(r.Metadata["repoDir"], a.repoDir)

	if r.PriorState["git:branchCreated"] == "true" {
		if strings.TrimSpace(repoDir) == "" {
			return fmt.Errorf("receipt metadata missing repoDir for git rollback")
		}
		baseBranch := r.PriorState["git:baseBranch"]
		baseCommit := r.PriorState["git:baseCommit"]
		prBranch := r.PriorState["git:prBranch"]

		curBranch, err := gitCurrentBranch(ctx, repoDir)
		if err != nil {
			return err
		}
		if curBranch == prBranch || (baseBranch != "" && baseBranch != "HEAD" && curBranch != baseBranch) {
			switch {
			case baseBranch != "" && baseBranch != "HEAD":
				if _, err := runGit(ctx, repoDir, "checkout", baseBranch); err != nil {
					return err
				}
			case baseCommit != "":
				if _, err := runGit(ctx, repoDir, "checkout", baseCommit); err != nil {
					return err
				}
			}
		}
		if prBranch != "" && gitBranchExists(ctx, repoDir, prBranch) {
			if _, err := runGit(ctx, repoDir, "branch", "-D", prBranch); err != nil {
				return err
			}
		}
	}

	// Sort keys so rollback is deterministic.
	var fileKeys []string
	for k := range r.PriorState {
		if strings.HasPrefix(k, "file:") {
			fileKeys = append(fileKeys, k)
		}
	}
	sort.Strings(fileKeys)

	for _, k := range fileKeys {
		relPath := strings.TrimPrefix(k, "file:")
		absPath, _, err := resolveWithinRepo(repoDir, relPath)
		if err != nil {
			return err
		}
		perm := fs.FileMode(0o600)
		if rawMode, ok := r.PriorState["mode:"+relPath]; ok && rawMode != "" {
			if parsed, parseErr := strconv.ParseUint(rawMode, 8, 32); parseErr == nil {
				perm = fs.FileMode(parsed)
			}
		}
		if err := os.WriteFile(absPath, []byte(r.PriorState[k]), perm); err != nil {
			return fmt.Errorf("restore file %q: %w", absPath, err)
		}
	}

	if err := removeArtifactFiles(r.Artifacts); err != nil {
		return err
	}
	return nil
}

type candidateFile struct {
	absPath  string
	relPath  string
	fromCBOM bool
	fromAST  bool
}

func walkGoFiles(ctx context.Context, scanDir, repoDir string, out map[string]candidateFile) error {
	base := repoDir
	if base == "" {
		base = scanDir
	}
	return filepath.WalkDir(scanDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		name := d.Name()
		if d.IsDir() {
			if path != scanDir && (name == ".git" || name == "vendor" || name == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if filepath.Ext(name) != ".go" || strings.HasSuffix(name, "_test.go") {
			return nil
		}
		absPath, relPath, err := resolveWithinRepo(base, path)
		if err != nil {
			return err
		}
		existing := out[absPath]
		existing.absPath = absPath
		existing.relPath = relPath
		existing.fromAST = true
		out[absPath] = existing
		return nil
	})
}

func (a *Adapter) checkCompat(goVersion string, groups []string, allowUnknown bool) ([]adapter.Precheck, error) {
	reg := a.compatReg
	if reg == nil {
		var err error
		reg, err = compat.Default()
		if err != nil {
			return nil, fmt.Errorf("load default compat registry: %w", err)
		}
	}

	prechecks := make([]adapter.Precheck, 0, len(groups))
	for _, g := range groups {
		res, err := reg.Check("go", goVersion, g)
		if err != nil {
			return nil, fmt.Errorf("check go compatibility for %s: %w", g, err)
		}
		switch res.Status {
		case compat.StatusSupported:
			prechecks = append(prechecks, adapter.Precheck{
				Kind:        "compat",
				Description: res.Reason,
				Required:    true,
			})
		case compat.StatusUnsupported:
			return nil, fmt.Errorf("go version %q does not support %s: %s", goVersion, g, res.Reason)
		case compat.StatusUnknown:
			if !allowUnknown {
				return nil, fmt.Errorf("go version %q compatibility is unknown for %s (set AllowUnknownVersions to override): %s", goVersion, g, res.Reason)
			}
			prechecks = append(prechecks, adapter.Precheck{
				Kind:        "compat",
				Description: fmt.Sprintf("allowed unknown compatibility: %s", res.Reason),
				Required:    false,
			})
		}
	}
	return prechecks, nil
}

func resolveDesiredGroups(requested []string, keepFallback bool) ([]groupSpec, []string, error) {
	if len(requested) == 0 {
		hybrid, _ := lookupGroupSpec("X25519MLKEM768")
		specs := []groupSpec{hybrid}
		names := []string{hybrid.Canonical}
		if keepFallback {
			x25519, _ := lookupGroupSpec("X25519")
			specs = append(specs, x25519)
			names = append(names, x25519.Canonical)
		}
		return specs, names, nil
	}

	var hybrids []groupSpec
	var classicals []groupSpec
	seen := make(map[string]struct{})
	for _, raw := range requested {
		spec, ok := lookupGroupSpec(raw)
		if !ok {
			return nil, nil, fmt.Errorf("unsupported Go TLS key-exchange group %q", raw)
		}
		if _, dup := seen[spec.Canonical]; dup {
			continue
		}
		seen[spec.Canonical] = struct{}{}
		if spec.Hybrid {
			hybrids = append(hybrids, spec)
		} else {
			classicals = append(classicals, spec)
		}
	}

	if len(hybrids) == 0 {
		return nil, nil, fmt.Errorf("desired groups %v must include at least one hybrid group", requested)
	}

	specs := make([]groupSpec, 0, len(hybrids)+len(classicals)+1)
	specs = append(specs, hybrids...)
	if keepFallback {
		if len(classicals) > 0 {
			specs = append(specs, classicals...)
		} else {
			x25519, _ := lookupGroupSpec("X25519")
			if _, dup := seen[x25519.Canonical]; !dup {
				specs = append(specs, x25519)
			}
		}
	}

	names := make([]string, 0, len(specs))
	for _, s := range specs {
		names = append(names, s.Canonical)
	}
	return specs, names, nil
}

func buildPRBundle(plan adapter.Plan, baseBranch, branchName, commitSHA string, files []string, now time.Time) prBundle {
	groupsText := strings.Join(plan.DesiredGroups, ", ")
	body := fmt.Sprintf(
		"Updates hardcoded Go `tls.Config.CurvePreferences` in `%s` to prioritize hybrid key exchange (%s).\n\n"+
			"Verification note: once deployed, re-probe with `cagility verify` to confirm the server selects hybrid for PQ-capable clients.\n",
		plan.Target, groupsText,
	)
	return prBundle{
		PlanID:        plan.ID,
		Adapter:       AdapterName,
		AssetID:       plan.AssetID,
		Target:        plan.Target,
		Title:         formatCommitMessage(plan.DesiredGroups),
		Body:          body,
		BaseBranch:    baseBranch,
		Branch:        branchName,
		Commit:        commitSHA,
		DesiredGroups: slices.Clone(plan.DesiredGroups),
		Files:         slices.Clone(files),
		Diff:          plan.Diff,
		CreatedAt:     now.UTC(),
	}
}

func formatCommitMessage(desiredGroups []string) string {
	lead := "X25519MLKEM768"
	if len(desiredGroups) > 0 && strings.TrimSpace(desiredGroups[0]) != "" {
		lead = desiredGroups[0]
	}
	return fmt.Sprintf("fix(tls): prefer hybrid %s in CurvePreferences", lead)
}

func computePlanID(assetID string, groups []string, mode adapter.ApplyMode, diff string) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s|%s|%s", assetID, strings.Join(groups, ","), mode, diff)
	return "prbot-" + hex.EncodeToString(h.Sum(nil))[:12]
}

func computeReceiptID(planID string, mode adapter.ApplyMode) string {
	h := sha256.New()
	_, _ = fmt.Fprintf(h, "%s|%s", planID, mode)
	return "prbot-rcpt-" + hex.EncodeToString(h.Sum(nil))[:12]
}

func resolveCBOMPath(cbomPath, repoDir string) string {
	if filepath.IsAbs(cbomPath) || repoDir == "" {
		return cbomPath
	}
	if _, err := os.Stat(cbomPath); err == nil {
		return cbomPath
	}
	joined := filepath.Join(repoDir, cbomPath)
	if _, err := os.Stat(joined); err == nil {
		return joined
	}
	return cbomPath
}

func hasGoModOrGit(dir string) bool {
	if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
		return true
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		return true
	}
	return false
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}
