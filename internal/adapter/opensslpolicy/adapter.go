// SPDX-License-Identifier: Apache-2.0

// Package opensslpolicy implements the cagility enforcement adapter for OpenSSL
// configuration files and system update-crypto-policies modules.
package opensslpolicy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/compat"
)

const (
	// AdapterName is the registered name of the OpenSSL policy adapter.
	AdapterName = "openssl-policy"

	// DefaultPatchFilename is the filename written for the openssl.cnf unified diff in ModePR.
	DefaultPatchFilename = "openssl.cnf.patch"
	// DefaultPmodFilename is the filename written for the update-crypto-policies module in ModePR.
	DefaultPmodFilename = "cagility-pq.pmod"
	// DefaultAnsibleFilename is the filename written for the Ansible playbook snippet in ModePR.
	DefaultAnsibleFilename = "ansible-openssl-pq.yml"

	defaultFixturePath  = "testdata/adapters/openssl"
	defaultHostCnfPath  = "/etc/pki/tls/openssl.cnf"
	defaultHostPmodPath = "/etc/crypto-policies/policies/modules/cagility-pq.pmod"

	metaOutputDir       = "outputDir"
	metaPatchContent    = "patchContent"
	metaPmodContent     = "pmodContent"
	metaAnsibleContent  = "ansibleContent"
	metaOpenSSLCnfPath  = "opensslCnfPath"
	metaOpenSSLCnfBody  = "opensslCnfContent"
	metaPmodPath        = "pmodPath"
	metaPmodBody        = "existingPmodContent"
	metaCompatStatus    = "compatStatus"
	metaCompatReason    = "compatReason"
	metaMinProtocol     = "minProtocol"
	metaExistedPrefix   = "existed:"
	metaVersionOverride = "opensslVersion"
)

var _ adapter.Adapter = (*Adapter)(nil)

// VersionDetector resolves the OpenSSL version string for a discovery scope.
type VersionDetector func(ctx context.Context) (string, error)

// Option configures an Adapter instance.
type Option func(*Adapter)

// WithCompatRegistry overrides the compatibility matrix used during discovery and planning.
func WithCompatRegistry(reg *compat.Registry) Option {
	return func(a *Adapter) {
		if reg != nil {
			a.compatRegistry = reg
		}
	}
}

// WithClock overrides the clock used for receipt timestamps.
func WithClock(now func() time.Time) Option {
	return func(a *Adapter) {
		if now != nil {
			a.now = now
		}
	}
}

// WithDefaultPaths sets fallback configuration paths used when Scope.Paths is empty.
func WithDefaultPaths(paths ...string) Option {
	cloned := slices.Clone(paths)
	return func(a *Adapter) {
		a.defaultPaths = cloned
	}
}

// WithVersionDetector injects a custom OpenSSL version detector used when no version
// is provided via scope metadata or an openssl.version file.
func WithVersionDetector(fn VersionDetector) Option {
	return func(a *Adapter) {
		a.versionDetector = fn
	}
}

// Adapter inspects OpenSSL configuration and emits reviewable patches, crypto-policy
// modules, and Ansible snippets. Direct live mutation (ModeDirect) is never permitted.
type Adapter struct {
	compatRegistry  *compat.Registry
	now             func() time.Time
	defaultPaths    []string
	versionDetector VersionDetector
}

// New constructs an OpenSSL policy Adapter configured with opts.
func New(opts ...Option) *Adapter {
	a := &Adapter{
		now: func() time.Time { return time.Now().UTC() },
	}
	for _, opt := range opts {
		if opt != nil {
			opt(a)
		}
	}
	return a
}

// Name returns the unique adapter name "openssl-policy".
func (a *Adapter) Name() string {
	return AdapterName
}

// Discover inspects OpenSSL configuration (openssl.cnf and .pmod files) under the
// configured paths or testdata/adapters/openssl/ and records OpenSSL version compatibility.
func (a *Adapter) Discover(ctx context.Context, scope adapter.Scope) ([]adapter.Asset, error) {
	if ctx == nil {
		return nil, errors.New("discovery context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("discover openssl-policy: %w", err)
	}

	reg, err := a.registry()
	if err != nil {
		return nil, err
	}

	if len(scope.Namespaces) > 0 {
		ns := strings.TrimSpace(scope.Metadata["namespace"])
		if ns != "" && !slices.Contains(scope.Namespaces, ns) {
			return []adapter.Asset{}, nil
		}
	}

	paths, explicit, err := a.resolveDiscoveryPaths(scope)
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return []adapter.Asset{}, nil
	}

	var assets []adapter.Asset
	for _, rawPath := range paths {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("discover openssl-policy: %w", err)
		}
		asset, found, err := a.inspectPath(ctx, reg, rawPath, explicit, scope)
		if err != nil {
			return nil, err
		}
		if found {
			assets = append(assets, asset)
		}
	}

	slices.SortFunc(assets, func(x, y adapter.Asset) int {
		return strings.Compare(x.ID, y.ID)
	})
	return assets, nil
}

func (a *Adapter) resolveDiscoveryPaths(scope adapter.Scope) ([]string, bool, error) {
	if len(scope.Paths) > 0 {
		out := make([]string, 0, len(scope.Paths))
		for _, p := range scope.Paths {
			cleaned := filepath.Clean(strings.TrimSpace(p))
			if cleaned == "" || cleaned == "." {
				return nil, true, errors.New("scope path must not be empty")
			}
			out = append(out, cleaned)
		}
		return out, true, nil
	}
	if len(a.defaultPaths) > 0 {
		out := make([]string, 0, len(a.defaultPaths))
		for _, p := range a.defaultPaths {
			cleaned := filepath.Clean(strings.TrimSpace(p))
			if cleaned != "" && cleaned != "." {
				out = append(out, cleaned)
			}
		}
		return out, true, nil
	}
	if _, err := os.Stat(defaultFixturePath); err == nil {
		return []string{defaultFixturePath}, false, nil
	}
	return nil, false, nil
}

func (a *Adapter) inspectPath(
	ctx context.Context,
	reg *compat.Registry,
	path string,
	explicit bool,
	scope adapter.Scope,
) (adapter.Asset, bool, error) {
	info, err := os.Stat(path)
	if err != nil {
		if !explicit && errors.Is(err, os.ErrNotExist) {
			return adapter.Asset{}, false, nil
		}
		return adapter.Asset{}, false, fmt.Errorf("stat %s: %w", path, err)
	}

	var (
		dir         string
		cnfPath     string
		cnfContent  string
		pmodPath    string
		pmodContent string
	)

	if info.IsDir() {
		dir = path
		candidateCnf := filepath.Join(dir, "openssl.cnf")
		if raw, err := readFileOptional(candidateCnf); err != nil {
			return adapter.Asset{}, false, err
		} else if raw != nil {
			cnfPath = candidateCnf
			cnfContent = string(raw)
		}

		pPath, pBody, err := findFirstPmod(dir)
		if err != nil {
			return adapter.Asset{}, false, err
		}
		pmodPath = pPath
		pmodContent = pBody
	} else {
		dir = filepath.Dir(path)
		raw, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // caller-configured OpenSSL config path
		if err != nil {
			return adapter.Asset{}, false, fmt.Errorf("read %s: %w", path, err)
		}
		if strings.EqualFold(filepath.Ext(path), ".pmod") {
			pmodPath = path
			pmodContent = string(raw)
		} else {
			cnfPath = path
			cnfContent = string(raw)
			pPath, pBody, err := findFirstPmod(dir)
			if err != nil {
				return adapter.Asset{}, false, err
			}
			pmodPath = pPath
			pmodContent = pBody
		}
	}

	if cnfPath == "" && pmodPath == "" {
		return adapter.Asset{}, false, nil
	}

	version, err := a.resolveVersion(ctx, dir, scope)
	if err != nil {
		return adapter.Asset{}, false, err
	}

	cnfInfo := parseOpenSSLConfig(cnfContent)
	currentGroups := slices.Clone(cnfInfo.groups)
	if len(currentGroups) == 0 && pmodContent != "" {
		currentGroups = parsePmodGroups(pmodContent)
	}

	compatRes, err := reg.Check("openssl", version, "X25519MLKEM768")
	if err != nil {
		return adapter.Asset{}, false, fmt.Errorf("check openssl compatibility: %w", err)
	}

	primaryLoc := cnfPath
	if primaryLoc == "" {
		primaryLoc = pmodPath
	}
	slashLoc := filepath.ToSlash(filepath.Clean(primaryLoc))
	target := strings.TrimSpace(scope.Metadata["target"])
	if target == "" {
		target = slashLoc
	}

	meta := map[string]string{
		metaCompatStatus: string(compatRes.Status),
		metaCompatReason: compatRes.Reason,
	}
	if cnfPath != "" {
		meta[metaOpenSSLCnfPath] = filepath.ToSlash(filepath.Clean(cnfPath))
		meta[metaOpenSSLCnfBody] = cnfContent
	}
	if pmodPath != "" {
		meta[metaPmodPath] = filepath.ToSlash(filepath.Clean(pmodPath))
		meta[metaPmodBody] = pmodContent
	}
	if cnfInfo.minProtocol != "" {
		meta[metaMinProtocol] = cnfInfo.minProtocol
	}

	return adapter.Asset{
		ID:               fmt.Sprintf("%s:%s", AdapterName, slashLoc),
		Adapter:          AdapterName,
		Kind:             "openssl-config",
		Target:           target,
		Namespace:        strings.TrimSpace(scope.Metadata["namespace"]),
		Labels:           maps.Clone(scope.Labels),
		Component:        "openssl",
		ComponentVersion: version,
		CurrentGroups:    currentGroups,
		Location:         slashLoc,
		Metadata:         meta,
	}, true, nil
}

func (a *Adapter) resolveVersion(ctx context.Context, dir string, scope adapter.Scope) (string, error) {
	if raw := strings.TrimSpace(scope.Metadata[metaVersionOverride]); raw != "" {
		if strings.Contains(strings.ToLower(raw), "libressl") {
			return "", nil
		}
		if parsed := parseOpenSSLVersion(raw); parsed != "" {
			return parsed, nil
		}
		return raw, nil
	}
	if a.versionDetector != nil {
		detected, err := a.versionDetector(ctx)
		if err != nil {
			return "", fmt.Errorf("detect openssl version: %w", err)
		}
		if strings.Contains(strings.ToLower(detected), "libressl") {
			return "", nil
		}
		if parsed := parseOpenSSLVersion(detected); parsed != "" {
			return parsed, nil
		}
		return strings.TrimSpace(detected), nil
	}
	if raw, err := readFileOptional(filepath.Join(dir, "openssl.version")); err != nil {
		return "", err
	} else if raw != nil {
		trimmed := strings.TrimSpace(string(raw))
		if parsed := parseOpenSSLVersion(trimmed); parsed != "" {
			return parsed, nil
		}
		return trimmed, nil
	}
	return "", nil
}

// Plan builds a pure, reviewable remediation plan for OpenSSL configuration and
// crypto-policies without writing any files. Unknown or unsupported OpenSSL versions
// are refused unless AllowUnknownVersions is enabled for unrecognized versions.
func (a *Adapter) Plan(ctx context.Context, desired adapter.Desired) (adapter.Plan, error) {
	if ctx == nil {
		return adapter.Plan{}, errors.New("plan context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return adapter.Plan{}, fmt.Errorf("plan openssl-policy: %w", err)
	}
	if desired.Asset.Adapter != "" && desired.Asset.Adapter != AdapterName {
		return adapter.Plan{}, fmt.Errorf("asset adapter %q does not match %q", desired.Asset.Adapter, AdapterName)
	}

	mode := adapter.EffectiveMode(desired.Mode)
	if mode != adapter.ModePR && mode != adapter.ModeDirect {
		return adapter.Plan{}, fmt.Errorf("unsupported apply mode %q", desired.Mode)
	}

	desiredGroups := normalizeDesiredGroups(desired.Groups, desired.KeepFallback)
	if len(desiredGroups) == 0 {
		return adapter.Plan{}, errors.New("desired groups must not be empty")
	}

	reg, err := a.registry()
	if err != nil {
		return adapter.Plan{}, err
	}

	prechecks := make([]adapter.Precheck, 0, len(desiredGroups))
	for _, grp := range desiredGroups {
		res, checkErr := reg.Check("openssl", desired.Asset.ComponentVersion, grp)
		if checkErr != nil {
			return adapter.Plan{}, fmt.Errorf("check compatibility for group %s: %w", grp, checkErr)
		}
		switch res.Status {
		case compat.StatusSupported:
			prechecks = append(prechecks, adapter.Precheck{
				Kind:        "compat",
				Description: res.Reason,
				Required:    true,
			})
		case compat.StatusUnsupported:
			if !desired.AllowUnknownVersions {
				return adapter.Plan{}, fmt.Errorf("openssl version %q unsupported for group %s: %s",
					desired.Asset.ComponentVersion, grp, res.Reason)
			}
			prechecks = append(prechecks, adapter.Precheck{
				Kind:        "compat-override",
				Description: fmt.Sprintf("allowed by override: %s", res.Reason),
				Required:    false,
			})
		case compat.StatusUnknown:
			if !desired.AllowUnknownVersions {
				return adapter.Plan{}, fmt.Errorf("openssl version %q unknown for group %s (set AllowUnknownVersions to override): %s",
					desired.Asset.ComponentVersion, grp, res.Reason)
			}
			prechecks = append(prechecks, adapter.Precheck{
				Kind:        "compat-override",
				Description: fmt.Sprintf("allowed unknown version by override: %s", res.Reason),
				Required:    false,
			})
		}
	}

	cnfPath := resolveOpenSSLCnfPath(desired.Asset)
	beforeCnf := desired.Asset.Metadata[metaOpenSSLCnfBody]
	if beforeCnf == "" && desired.Asset.Location != "" && !strings.HasSuffix(strings.ToLower(desired.Asset.Location), ".pmod") {
		if raw, readErr := readFileOptional(desired.Asset.Location); readErr != nil {
			return adapter.Plan{}, readErr
		} else if raw != nil {
			beforeCnf = string(raw)
		}
	}
	afterCnf := updateOpenSSLConfig(beforeCnf, desiredGroups)
	cnfDiff := adapter.UnifiedDiff(cnfPath, beforeCnf, afterCnf)

	pmodTargetPath := desired.Asset.Metadata[metaPmodPath]
	if pmodTargetPath == "" {
		pmodTargetPath = defaultHostPmodPath
	}
	beforePmod := desired.Asset.Metadata[metaPmodBody]
	pmodContent := renderPmod(desiredGroups)
	pmodDiff := adapter.UnifiedDiff(DefaultPmodFilename, beforePmod, pmodContent)

	ansibleContent := renderAnsiblePlaybook(cnfPath, pmodTargetPath, desiredGroups)
	ansibleDiff := adapter.UnifiedDiff(DefaultAnsibleFilename, "", ansibleContent)

	changes := []adapter.Change{
		{
			Path:   cnfPath,
			Before: beforeCnf,
			After:  afterCnf,
			Diff:   cnfDiff,
		},
		{
			Path:   DefaultPmodFilename,
			Before: beforePmod,
			After:  pmodContent,
			Diff:   pmodDiff,
		},
		{
			Path:   DefaultAnsibleFilename,
			Before: "",
			After:  ansibleContent,
			Diff:   ansibleDiff,
		},
	}

	target := desired.Asset.Target
	if target == "" {
		target = cnfPath
	}
	assetID := desired.Asset.ID
	if assetID == "" {
		assetID = fmt.Sprintf("%s:%s", AdapterName, target)
	}

	planID := computePlanID(assetID, target, mode, desiredGroups, cnfDiff, pmodContent)

	return adapter.Plan{
		ID:                   planID,
		Adapter:              AdapterName,
		AssetID:              assetID,
		Target:               target,
		Mode:                 mode,
		Approver:             desired.Approver,
		DesiredGroups:        desiredGroups,
		Changes:              changes,
		Diff:                 cnfDiff,
		RiskLevel:            "medium",
		Prechecks:            prechecks,
		RollbackSummary:      "Restore previous artifact files in OutputDir and remove newly created files.",
		AllowUnknownVersions: desired.AllowUnknownVersions,
		Metadata: map[string]string{
			metaOutputDir:      strings.TrimSpace(desired.OutputDir),
			metaOpenSSLCnfPath: cnfPath,
			metaPatchContent:   cnfDiff,
			metaPmodContent:    pmodContent,
			metaAnsibleContent: ansibleContent,
		},
	}, nil
}

// Apply emits reviewable artifacts (openssl.cnf.patch, cagility-pq.pmod, and
// ansible-openssl-pq.yml) into OutputDir in ModePR. It unconditionally rejects ModeDirect.
func (a *Adapter) Apply(ctx context.Context, plan adapter.Plan) (adapter.Receipt, error) {
	if ctx == nil {
		return adapter.Receipt{}, errors.New("apply context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return adapter.Receipt{}, fmt.Errorf("apply openssl-policy: %w", err)
	}
	if plan.Adapter != "" && plan.Adapter != AdapterName {
		return adapter.Receipt{}, fmt.Errorf("plan adapter %q does not match %q", plan.Adapter, AdapterName)
	}

	mode := adapter.EffectiveMode(plan.Mode)
	if mode == adapter.ModeDirect {
		return adapter.Receipt{}, errors.New("openssl-policy adapter does not support ModeDirect: host OpenSSL changes require ModePR reviewable artifacts")
	}
	if mode != adapter.ModePR {
		return adapter.Receipt{}, fmt.Errorf("unsupported apply mode %q for openssl-policy adapter", plan.Mode)
	}

	outputDir := strings.TrimSpace(plan.Metadata[metaOutputDir])
	if outputDir == "" {
		return adapter.Receipt{}, errors.New("outputDir is required for openssl-policy ModePR apply")
	}

	pmodContent, hasPmod := plan.Metadata[metaPmodContent]
	ansibleContent, hasAnsible := plan.Metadata[metaAnsibleContent]
	patchContent, hasPatch := plan.Metadata[metaPatchContent]
	if !hasPmod || !hasAnsible || !hasPatch {
		return adapter.Receipt{}, errors.New("plan metadata missing generated openssl-policy artifacts")
	}
	if patchContent == "" {
		patchContent = "# No changes required: openssl.cnf already matches desired groups.\n"
	}

	cleanOut := filepath.Clean(outputDir)
	if err := os.MkdirAll(cleanOut, 0o750); err != nil {
		return adapter.Receipt{}, fmt.Errorf("create output dir %s: %w", cleanOut, err)
	}

	desiredFiles := []struct {
		path    string
		content string
	}{
		{path: filepath.Join(cleanOut, DefaultPatchFilename), content: patchContent},
		{path: filepath.Join(cleanOut, DefaultPmodFilename), content: pmodContent},
		{path: filepath.Join(cleanOut, DefaultAnsibleFilename), content: ansibleContent},
	}

	priorState := make(map[string]string, len(desiredFiles))
	newState := make(map[string]string, len(desiredFiles))
	meta := make(map[string]string, len(desiredFiles)+1)
	meta[metaOutputDir] = cleanOut
	artifacts := make([]string, 0, len(desiredFiles))
	changed := false

	for _, f := range desiredFiles {
		existing, err := os.ReadFile(filepath.Clean(f.path)) //nolint:gosec // path is within validated OutputDir
		switch {
		case err == nil:
			priorState[f.path] = string(existing)
			meta[metaExistedPrefix+f.path] = "true"
			if string(existing) != f.content {
				if writeErr := os.WriteFile(f.path, []byte(f.content), 0o600); writeErr != nil {
					return adapter.Receipt{}, fmt.Errorf("write %s: %w", f.path, writeErr)
				}
				changed = true
			}
		case errors.Is(err, os.ErrNotExist):
			priorState[f.path] = ""
			meta[metaExistedPrefix+f.path] = "false"
			if writeErr := os.WriteFile(f.path, []byte(f.content), 0o600); writeErr != nil {
				return adapter.Receipt{}, fmt.Errorf("write %s: %w", f.path, writeErr)
			}
			changed = true
		default:
			return adapter.Receipt{}, fmt.Errorf("read prior artifact %s: %w", f.path, err)
		}
		newState[f.path] = f.content
		artifacts = append(artifacts, f.path)
	}

	appliedAt := a.now().UTC()
	return adapter.Receipt{
		ID:         computeReceiptID(plan.ID, cleanOut, appliedAt),
		PlanID:     plan.ID,
		Adapter:    AdapterName,
		AssetID:    plan.AssetID,
		Target:     plan.Target,
		Mode:       mode,
		Approver:   plan.Approver,
		AppliedAt:  appliedAt,
		Changed:    changed,
		PriorState: priorState,
		NewState:   newState,
		Artifacts:  artifacts,
		Metadata:   meta,
	}, nil
}

// Rollback restores exact prior contents in OutputDir or removes files that were
// newly created during Apply.
func (a *Adapter) Rollback(ctx context.Context, receipt adapter.Receipt) error {
	if ctx == nil {
		return errors.New("rollback context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("rollback openssl-policy: %w", err)
	}
	if receipt.Adapter != "" && receipt.Adapter != AdapterName {
		return fmt.Errorf("receipt adapter %q does not match %q", receipt.Adapter, AdapterName)
	}
	if receipt.Mode == adapter.ModeDirect {
		return errors.New("openssl-policy adapter does not support ModeDirect rollback")
	}

	paths := collectRollbackPaths(receipt)
	for _, p := range paths {
		existed, hasExistedFlag := receipt.Metadata[metaExistedPrefix+p]
		priorContent, hasPrior := receipt.PriorState[p]

		shouldRestore := existed == "true" || (!hasExistedFlag && hasPrior && priorContent != "")
		if shouldRestore {
			if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
				return fmt.Errorf("ensure parent dir for %s: %w", p, err)
			}
			if err := os.WriteFile(p, []byte(priorContent), 0o600); err != nil {
				return fmt.Errorf("restore %s: %w", p, err)
			}
			continue
		}

		if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", p, err)
		}
	}
	return nil
}

func (a *Adapter) registry() (*compat.Registry, error) {
	if a.compatRegistry != nil {
		return a.compatRegistry, nil
	}
	reg, err := compat.Default()
	if err != nil {
		return nil, fmt.Errorf("load default compatibility registry: %w", err)
	}
	return reg, nil
}

func readFileOptional(path string) ([]byte, error) {
	raw, err := os.ReadFile(filepath.Clean(path)) //nolint:gosec // caller-configured OpenSSL config path
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	return raw, nil
}

func findFirstPmod(dir string) (string, string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", "", fmt.Errorf("read dir %s: %w", dir, err)
	}
	var names []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if strings.EqualFold(filepath.Ext(entry.Name()), ".pmod") {
			names = append(names, entry.Name())
		}
	}
	if len(names) == 0 {
		return "", "", nil
	}
	slices.Sort(names)
	p := filepath.Join(dir, names[0])
	raw, err := os.ReadFile(filepath.Clean(p)) //nolint:gosec // discovered .pmod path in scope dir
	if err != nil {
		return "", "", fmt.Errorf("read %s: %w", p, err)
	}
	return p, string(raw), nil
}

func normalizeDesiredGroups(groups []string, keepFallback bool) []string {
	var out []string
	if len(groups) == 0 {
		out = []string{"X25519MLKEM768"}
	} else {
		out = dedupeStrings(groups)
	}
	if keepFallback && !slices.Contains(out, "X25519") {
		out = append(out, "X25519")
	}
	return out
}

func resolveOpenSSLCnfPath(asset adapter.Asset) string {
	if p := strings.TrimSpace(asset.Metadata[metaOpenSSLCnfPath]); p != "" {
		return filepath.ToSlash(filepath.Clean(p))
	}
	loc := strings.TrimSpace(asset.Location)
	if loc != "" && !strings.HasSuffix(strings.ToLower(loc), ".pmod") {
		return filepath.ToSlash(filepath.Clean(loc))
	}
	return defaultHostCnfPath
}

func collectRollbackPaths(receipt adapter.Receipt) []string {
	seen := make(map[string]struct{}, len(receipt.Artifacts)+len(receipt.PriorState))
	var paths []string
	for _, p := range receipt.Artifacts {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			paths = append(paths, p)
		}
	}
	var extra []string
	for p := range receipt.PriorState {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			extra = append(extra, p)
		}
	}
	slices.Sort(extra)
	return append(paths, extra...)
}

func computePlanID(assetID, target string, mode adapter.ApplyMode, groups []string, diff, pmod string) string {
	raw := fmt.Sprintf("%s|%s|%s|%s|%s|%s", assetID, target, mode, strings.Join(groups, ":"), diff, pmod)
	sum := sha256.Sum256([]byte(raw))
	return "plan-" + hex.EncodeToString(sum[:8])
}

func computeReceiptID(planID, outDir string, appliedAt time.Time) string {
	raw := fmt.Sprintf("%s|%s|%s", planID, outDir, appliedAt.UTC().Format(time.RFC3339Nano))
	sum := sha256.Sum256([]byte(raw))
	return "rcpt-" + hex.EncodeToString(sum[:8])
}
