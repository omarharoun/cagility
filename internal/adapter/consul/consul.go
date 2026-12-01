// SPDX-License-Identifier: Apache-2.0

// Package consul implements the cagility enforcement adapter for Consul Mesh CRDs
// and Consul agent JSON/HCL TLS key-exchange configuration.
package consul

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
	"sort"
	"strings"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/compat"
	"github.com/omarharoun/cagility/internal/groups"
)

const (
	// AdapterName is the unique identifier for the Consul adapter.
	AdapterName = "consul"

	kindMeshCRD     = "Mesh"
	kindAgentConfig = "AgentConfig"

	defaultGroup  = "X25519MLKEM768"
	fallbackGroup = "X25519"

	stateKeyMeshCRD = "mesh.crd.json"

	metaKind             = "resourceKind"
	metaNamespace        = "namespace"
	metaName             = "name"
	metaLocation         = "location"
	metaFormat           = "format"
	metaEnvoyVersion     = "envoyVersion"
	metaOutputDir        = "outputDir"
	metaRenderedManifest = "renderedManifest"
)

var meshGVR = schema.GroupVersionResource{
	Group:    "consul.hashicorp.com",
	Version:  "v1alpha1",
	Resource: "meshes",
}

// Option configures a Consul Adapter instance.
type Option func(*Adapter)

// Adapter discovers, plans, applies, and rolls back Consul Mesh CRDs and agent config files.
type Adapter struct {
	dynClient            dynamic.Interface
	configDir            string
	configPaths          []string
	compatReg            *compat.Registry
	groupReg             *groups.Registry
	now                  func() time.Time
	allowDirect          bool
	outputDir            string
	defaultConsulVersion string
	defaultEnvoyVersion  string
}

// New constructs a Consul Adapter configured with the supplied options.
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

// WithDynamicClient configures the Kubernetes dynamic client used to read and update Consul Mesh CRDs.
func WithDynamicClient(client dynamic.Interface) Option {
	return func(a *Adapter) {
		a.dynClient = client
	}
}

// WithConfigDir configures a local directory containing Consul agent config or Mesh YAML files.
func WithConfigDir(dir string) Option {
	return func(a *Adapter) {
		a.configDir = strings.TrimSpace(dir)
	}
}

// WithConfigPaths configures explicit local Consul agent config or Mesh YAML file paths.
func WithConfigPaths(paths ...string) Option {
	return func(a *Adapter) {
		for _, p := range paths {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				a.configPaths = append(a.configPaths, filepath.Clean(trimmed))
			}
		}
	}
}

// WithCompatRegistry overrides the compatibility registry used during Plan prechecks.
func WithCompatRegistry(reg *compat.Registry) Option {
	return func(a *Adapter) {
		a.compatReg = reg
	}
}

// WithClock overrides the clock used to timestamp receipts.
func WithClock(now func() time.Time) Option {
	return func(a *Adapter) {
		if now != nil {
			a.now = now
		}
	}
}

// WithAllowDirect controls whether Apply permits ModeDirect mutations.
// By default direct mutations are disabled so Apply defaults safely to ModePR.
func WithAllowDirect(allow bool) Option {
	return func(a *Adapter) {
		a.allowDirect = allow
	}
}

// WithOutputDir configures the default output directory for ModePR patch and manifest artifacts.
func WithOutputDir(dir string) Option {
	return func(a *Adapter) {
		a.outputDir = strings.TrimSpace(dir)
	}
}

// WithConsulVersion supplies a fallback Consul version when resources or files omit version metadata.
func WithConsulVersion(version string) Option {
	return func(a *Adapter) {
		a.defaultConsulVersion = strings.TrimSpace(version)
	}
}

// WithEnvoyVersion supplies a fallback Envoy build version when resources or files omit Envoy metadata.
func WithEnvoyVersion(version string) Option {
	return func(a *Adapter) {
		a.defaultEnvoyVersion = strings.TrimSpace(version)
	}
}

// Name returns the adapter identifier ("consul").
func (a *Adapter) Name() string {
	return AdapterName
}

// Discover reads Consul Mesh CRDs (from Kubernetes dynamic client) and/or local Consul
// JSON/HCL agent config and Mesh YAML files, returning discovered adapter Assets.
func (a *Adapter) Discover(ctx context.Context, scope adapter.Scope) ([]adapter.Asset, error) {
	if ctx == nil {
		return nil, errors.New("consul discover context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("consul discover cancelled: %w", err)
	}

	var assets []adapter.Asset

	if a.dynClient != nil {
		crdAssets, err := a.discoverMeshCRDs(ctx, scope)
		if err != nil {
			return nil, err
		}
		assets = append(assets, crdAssets...)
	}

	files, explicit, err := a.collectConfigFiles(scope)
	if err != nil {
		return nil, err
	}
	for _, p := range files {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("consul discover cancelled: %w", err)
		}
		asset, ok, err := a.discoverLocalFile(p, scope, explicit)
		if err != nil {
			return nil, err
		}
		if ok {
			assets = append(assets, asset)
		}
	}

	sort.Slice(assets, func(i, j int) bool {
		return assets[i].ID < assets[j].ID
	})
	return assets, nil
}

func (a *Adapter) discoverMeshCRDs(ctx context.Context, scope adapter.Scope) ([]adapter.Asset, error) {
	namespaces := normalizeNamespaces(scope.Namespaces)
	if len(namespaces) == 0 {
		namespaces = []string{metav1.NamespaceAll}
	}

	var assets []adapter.Asset
	for _, ns := range namespaces {
		var list *unstructured.UnstructuredList
		var err error
		if ns == metav1.NamespaceAll {
			list, err = a.dynClient.Resource(meshGVR).Namespace(metav1.NamespaceAll).List(ctx, metav1.ListOptions{})
		} else {
			list, err = a.dynClient.Resource(meshGVR).Namespace(ns).List(ctx, metav1.ListOptions{})
		}
		if err != nil {
			return nil, fmt.Errorf("list consul Mesh CRDs (namespace %q): %w", ns, err)
		}

		for i := range list.Items {
			obj := &list.Items[i]
			if !labelsMatch(obj.GetLabels(), scope.Labels) {
				continue
			}
			assets = append(assets, assetFromMeshCRD(obj, fmt.Sprintf("mesh:%s/%s", obj.GetNamespace(), obj.GetName()), scope, a.defaultConsulVersion, a.defaultEnvoyVersion))
		}
	}
	return assets, nil
}

func assetFromMeshCRD(obj *unstructured.Unstructured, location string, scope adapter.Scope, defaultConsul, defaultEnvoy string) adapter.Asset {
	inCurves, outCurves := extractMeshCRDState(obj)
	combined := mergeUniqueStrings(inCurves, outCurves)

	labels := obj.GetLabels()
	annotations := obj.GetAnnotations()
	consulVer := firstNonEmpty(
		labels["app.kubernetes.io/version"],
		labels["consul.hashicorp.com/version"],
		annotations["consul.hashicorp.com/version"],
		annotations["cagility.example/consul-version"],
		scope.Metadata["consulVersion"],
		defaultConsul,
	)
	specEnvoyVer, _, _ := unstructured.NestedString(obj.Object, "spec", "envoy", "version")
	envoyVer := firstNonEmpty(
		annotations["consul.hashicorp.com/envoy-version"],
		annotations["cagility.example/envoy-version"],
		labels["envoy.io/version"],
		specEnvoyVer,
		scope.Metadata[metaEnvoyVersion],
		defaultEnvoy,
	)

	ns := obj.GetNamespace()
	name := obj.GetName()
	target := name
	if ns != "" {
		target = fmt.Sprintf("%s/%s", ns, name)
	}

	meta := map[string]string{
		metaKind:         kindMeshCRD,
		metaLocation:     location,
		metaNamespace:    ns,
		metaName:         name,
		"incomingCurves": strings.Join(inCurves, ","),
		"outgoingCurves": strings.Join(outCurves, ","),
	}
	if envoyVer != "" {
		meta[metaEnvoyVersion] = envoyVer
	}

	id := fmt.Sprintf("consul:mesh:%s", target)
	if !strings.HasPrefix(location, "mesh:") {
		id = fmt.Sprintf("consul:file:%s", location)
	}

	return adapter.Asset{
		ID:               id,
		Adapter:          AdapterName,
		Kind:             kindMeshCRD,
		Target:           target,
		Namespace:        ns,
		Service:          name,
		Labels:           maps.Clone(labels),
		Exposure:         "mesh",
		Component:        AdapterName,
		ComponentVersion: consulVer,
		CurrentGroups:    combined,
		Location:         location,
		Metadata:         meta,
	}
}

func (a *Adapter) collectConfigFiles(scope adapter.Scope) ([]string, bool, error) {
	if len(scope.Paths) > 0 {
		out := make([]string, 0, len(scope.Paths))
		for _, p := range scope.Paths {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				out = append(out, filepath.Clean(trimmed))
			}
		}
		sort.Strings(out)
		return out, true, nil
	}

	seen := make(map[string]struct{})
	var files []string
	explicit := len(a.configPaths) > 0
	for _, p := range a.configPaths {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			files = append(files, p)
		}
	}

	if a.configDir != "" {
		entries, err := os.ReadDir(filepath.Clean(a.configDir))
		if err != nil {
			return nil, false, fmt.Errorf("read consul config directory %s: %w", a.configDir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if ext != ".json" && ext != ".hcl" && ext != ".yaml" && ext != ".yml" {
				continue
			}
			full := filepath.Clean(filepath.Join(a.configDir, entry.Name()))
			if _, ok := seen[full]; !ok {
				seen[full] = struct{}{}
				files = append(files, full)
			}
		}
	}

	sort.Strings(files)
	return files, explicit, nil
}

func (a *Adapter) discoverLocalFile(path string, scope adapter.Scope, failOnUnrelated bool) (adapter.Asset, bool, error) {
	cleaned := filepath.Clean(path)
	// #nosec G304 -- path originates from configured config directory or explicit caller paths.
	data, err := os.ReadFile(cleaned)
	if err != nil {
		return adapter.Asset{}, false, fmt.Errorf("read consul config %s: %w", cleaned, err)
	}

	ext := strings.ToLower(filepath.Ext(cleaned))
	switch ext {
	case ".yaml", ".yml":
		obj, isMesh, err := parseUnstructuredYAML(data)
		if err != nil {
			if !failOnUnrelated {
				return adapter.Asset{}, false, nil
			}
			return adapter.Asset{}, false, fmt.Errorf("parse consul yaml %s: %w", cleaned, err)
		}
		if !isMesh {
			return adapter.Asset{}, false, nil
		}
		if len(scope.Namespaces) > 0 && obj.GetNamespace() != "" && !slices.Contains(scope.Namespaces, obj.GetNamespace()) {
			return adapter.Asset{}, false, nil
		}
		if !labelsMatch(obj.GetLabels(), scope.Labels) {
			return adapter.Asset{}, false, nil
		}
		return assetFromMeshCRD(obj, cleaned, scope, a.defaultConsulVersion, a.defaultEnvoyVersion), true, nil

	case ".json", ".hcl":
		var parsed parsedAgentConfig
		if ext == ".json" {
			parsed, err = parseAgentJSON(data)
		} else {
			parsed, err = parseAgentHCL(data)
		}
		if err != nil {
			return adapter.Asset{}, false, fmt.Errorf("parse consul agent config %s: %w", cleaned, err)
		}

		consulVer := firstNonEmpty(parsed.consulVersion, scope.Metadata["consulVersion"], a.defaultConsulVersion)
		envoyVer := firstNonEmpty(parsed.envoyVersion, scope.Metadata[metaEnvoyVersion], a.defaultEnvoyVersion)

		meta := map[string]string{
			metaKind:     kindAgentConfig,
			metaFormat:   parsed.format,
			metaLocation: cleaned,
		}
		if envoyVer != "" {
			meta[metaEnvoyVersion] = envoyVer
		}

		return adapter.Asset{
			ID:               fmt.Sprintf("consul:agent:%s", cleaned),
			Adapter:          AdapterName,
			Kind:             kindAgentConfig,
			Target:           cleaned,
			Service:          filepath.Base(cleaned),
			Exposure:         "agent",
			Component:        AdapterName,
			ComponentVersion: consulVer,
			CurrentGroups:    parsed.currentCurves,
			Location:         cleaned,
			Metadata:         meta,
		}, true, nil

	default:
		return adapter.Asset{}, false, nil
	}
}

// Plan computes a pure, deterministic change plan for a Consul Mesh CRD or agent config
// without writing to Kubernetes or the filesystem.
func (a *Adapter) Plan(ctx context.Context, desired adapter.Desired) (adapter.Plan, error) {
	if ctx == nil {
		return adapter.Plan{}, errors.New("consul plan context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return adapter.Plan{}, fmt.Errorf("consul plan cancelled: %w", err)
	}

	desiredCurves, err := a.resolveDesiredCurves(desired.Groups, desired.KeepFallback)
	if err != nil {
		return adapter.Plan{}, err
	}

	prechecks, err := a.validateCompat(desired, desiredCurves)
	if err != nil {
		return adapter.Plan{}, err
	}

	effectiveMode := adapter.EffectiveMode(desired.Mode)
	planMeta := map[string]string{
		metaLocation: desired.Asset.Location,
		metaKind:     desired.Asset.Kind,
	}
	if strings.TrimSpace(desired.OutputDir) != "" {
		planMeta[metaOutputDir] = strings.TrimSpace(desired.OutputDir)
	}

	var changes []adapter.Change
	var combinedDiff strings.Builder

	switch {
	case strings.HasPrefix(desired.Asset.Location, "mesh:"):
		crdChanges, rendered, crdMeta, err := a.planMeshCRD(ctx, desired.Asset, desiredCurves)
		if err != nil {
			return adapter.Plan{}, err
		}
		changes = crdChanges
		maps.Copy(planMeta, crdMeta)
		if rendered != "" {
			planMeta[metaRenderedManifest] = rendered
		}
	case desired.Asset.Location != "":
		fileChanges, fileFormat, err := a.planLocalFile(desired.Asset.Location, desiredCurves)
		if err != nil {
			return adapter.Plan{}, err
		}
		changes = fileChanges
		if fileFormat != "" {
			planMeta[metaFormat] = fileFormat
		}
	default:
		return adapter.Plan{}, errors.New("consul asset location must not be empty")
	}

	for _, c := range changes {
		combinedDiff.WriteString(c.Diff)
	}

	if !desired.KeepFallback {
		prechecks = append(prechecks, adapter.Precheck{
			Kind:        "probe",
			Description: "Probe mesh peers in pq-only mode before removing classical X25519 fallback",
			Required:    true,
		})
	}

	riskLevel := "low"
	if !desired.KeepFallback {
		riskLevel = "medium"
	}

	return adapter.Plan{
		ID:                   deterministicID("consul-plan", desired.Asset.ID, string(effectiveMode), strings.Join(desiredCurves, ",")),
		Adapter:              AdapterName,
		AssetID:              desired.Asset.ID,
		Target:               desired.Asset.Target,
		Mode:                 effectiveMode,
		Approver:             desired.Approver,
		DesiredGroups:        desiredCurves,
		Changes:              changes,
		Diff:                 combinedDiff.String(),
		RiskLevel:            riskLevel,
		Prechecks:            prechecks,
		RollbackSummary:      fmt.Sprintf("Restore exact prior Consul TLS group configuration for %s from Receipt.PriorState", desired.Asset.Target),
		AllowUnknownVersions: desired.AllowUnknownVersions,
		Metadata:             planMeta,
	}, nil
}

func (a *Adapter) resolveDesiredCurves(requested []string, keepFallback bool) ([]string, error) {
	reg := a.groupReg
	if reg == nil {
		var err error
		reg, err = groups.Default()
		if err != nil {
			return nil, fmt.Errorf("load group registry: %w", err)
		}
	}

	var curves []string
	seen := make(map[string]struct{})
	addCurve := func(raw string) error {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" {
			return nil
		}
		grp, ok := reg.LookupByName(trimmed)
		if !ok {
			return fmt.Errorf("unknown key-exchange group %q", trimmed)
		}
		if _, exists := seen[grp.Name]; !exists {
			seen[grp.Name] = struct{}{}
			curves = append(curves, grp.Name)
		}
		return nil
	}

	if len(requested) == 0 {
		if err := addCurve(defaultGroup); err != nil {
			return nil, err
		}
	} else {
		for _, g := range requested {
			if err := addCurve(g); err != nil {
				return nil, err
			}
		}
	}

	if len(curves) == 0 {
		return nil, errors.New("desired curves must not be empty")
	}

	if keepFallback {
		hasClassical := false
		for _, c := range curves {
			if grp, ok := reg.LookupByName(c); ok && !grp.Hybrid {
				hasClassical = true
				break
			}
		}
		if !hasClassical {
			if err := addCurve(fallbackGroup); err != nil {
				return nil, err
			}
		}
	}

	return curves, nil
}

func (a *Adapter) validateCompat(desired adapter.Desired, curves []string) ([]adapter.Precheck, error) {
	reg := a.compatReg
	if reg == nil {
		var err error
		reg, err = compat.Default()
		if err != nil {
			return nil, fmt.Errorf("load compat registry: %w", err)
		}
	}

	var prechecks []adapter.Precheck
	consulVer := strings.TrimSpace(desired.Asset.ComponentVersion)
	envoyVer := strings.TrimSpace(desired.Asset.Metadata[metaEnvoyVersion])
	isMeshCRD := desired.Asset.Kind == kindMeshCRD || strings.HasPrefix(desired.Asset.Location, "mesh:")

	checkOne := func(comp, ver string) error {
		for _, group := range curves {
			res, err := reg.Check(comp, ver, group)
			if err != nil {
				return fmt.Errorf("compat check %s %q for %s: %w", comp, ver, group, err)
			}
			switch res.Status {
			case compat.StatusSupported:
				prechecks = append(prechecks, adapter.Precheck{
					Kind:        "compat",
					Description: res.Reason,
					Required:    true,
				})
			case compat.StatusUnsupported:
				return fmt.Errorf("%s version check failed: %s", comp, res.Reason)
			case compat.StatusUnknown:
				if !desired.AllowUnknownVersions {
					return fmt.Errorf("%s version check failed closed: %s", comp, res.Reason)
				}
				prechecks = append(prechecks, adapter.Precheck{
					Kind:        "compat-override",
					Description: fmt.Sprintf("AllowUnknownVersions enabled: %s", res.Reason),
					Required:    false,
				})
			}
		}
		return nil
	}

	if isMeshCRD {
		// Mesh CRD requires Envoy build version precheck; also validate Consul version if present.
		if err := checkOne("envoy", envoyVer); err != nil {
			return nil, err
		}
		if consulVer != "" {
			if err := checkOne(AdapterName, consulVer); err != nil {
				return nil, err
			}
		}
	} else {
		// Agent config validates Consul version and optionally Envoy version when present.
		if err := checkOne(AdapterName, consulVer); err != nil {
			return nil, err
		}
		if envoyVer != "" {
			if err := checkOne("envoy", envoyVer); err != nil {
				return nil, err
			}
		}
	}

	return prechecks, nil
}

func (a *Adapter) planMeshCRD(ctx context.Context, asset adapter.Asset, curves []string) ([]adapter.Change, string, map[string]string, error) {
	if a.dynClient == nil {
		return nil, "", nil, errors.New("consul dynamic client is required for Mesh CRD assets")
	}
	ns, name, err := parseMeshLocation(asset.Location)
	if err != nil {
		return nil, "", nil, err
	}

	obj, err := a.getMeshCRD(ctx, ns, name)
	if err != nil {
		return nil, "", nil, err
	}

	updated, changed, err := updateMeshCRDObject(obj, curves)
	if err != nil {
		return nil, "", nil, err
	}

	meta := map[string]string{
		metaKind:      kindMeshCRD,
		metaNamespace: ns,
		metaName:      name,
	}
	if !changed {
		return nil, "", meta, nil
	}

	beforeYAML, err := renderUnstructuredYAML(obj)
	if err != nil {
		return nil, "", nil, err
	}
	afterYAML, err := renderUnstructuredYAML(updated)
	if err != nil {
		return nil, "", nil, err
	}

	diffPath := fmt.Sprintf("meshes/%s/%s.yaml", nsOrCluster(ns), name)
	changes := []adapter.Change{
		{
			Path:   diffPath,
			Before: beforeYAML,
			After:  afterYAML,
			Diff:   adapter.UnifiedDiff(diffPath, beforeYAML, afterYAML),
		},
	}
	return changes, afterYAML, meta, nil
}

func (a *Adapter) planLocalFile(location string, curves []string) ([]adapter.Change, string, error) {
	cleaned := filepath.Clean(location)
	// #nosec G304 -- location is a config path discovered or configured by the caller.
	beforeBytes, err := os.ReadFile(cleaned)
	if err != nil {
		return nil, "", fmt.Errorf("read consul config %s: %w", cleaned, err)
	}

	ext := strings.ToLower(filepath.Ext(cleaned))
	var afterBytes []byte
	var format string

	switch ext {
	case ".json":
		format = "json"
		afterBytes, err = updateAgentJSON(beforeBytes, curves)
	case ".hcl":
		format = "hcl"
		afterBytes, err = updateAgentHCL(beforeBytes, curves)
	case ".yaml", ".yml":
		format = "yaml"
		obj, isMesh, parseErr := parseUnstructuredYAML(beforeBytes)
		if parseErr != nil {
			return nil, "", parseErr
		}
		if !isMesh {
			return nil, "", fmt.Errorf("yaml file %s is not a consul.hashicorp.com Mesh resource", cleaned)
		}
		updated, changed, updErr := updateMeshCRDObject(obj, curves)
		if updErr != nil {
			return nil, "", updErr
		}
		if !changed {
			return nil, format, nil
		}
		rendered, rendErr := renderUnstructuredYAML(updated)
		if rendErr != nil {
			return nil, "", rendErr
		}
		afterBytes = []byte(rendered)
	default:
		return nil, "", fmt.Errorf("unsupported consul config extension %q for %s", ext, cleaned)
	}
	if err != nil {
		return nil, "", err
	}

	before := string(beforeBytes)
	after := string(afterBytes)
	if before == after {
		return nil, format, nil
	}

	return []adapter.Change{
		{
			Path:   cleaned,
			Before: before,
			After:  after,
			Diff:   adapter.UnifiedDiff(cleaned, before, after),
		},
	}, format, nil
}

// Apply executes the supplied Plan. ModePR (default) writes reviewable manifest/config
// and patch artifacts to OutputDir without mutating cluster or source files.
// ModeDirect requires WithAllowDirect(true) and a non-empty Approver. Apply is idempotent.
func (a *Adapter) Apply(ctx context.Context, plan adapter.Plan) (adapter.Receipt, error) {
	if ctx == nil {
		return adapter.Receipt{}, errors.New("consul apply context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return adapter.Receipt{}, fmt.Errorf("consul apply cancelled: %w", err)
	}

	if err := adapter.ValidateApplyAuth(plan.Mode, plan.Approver, a.allowDirect); err != nil {
		return adapter.Receipt{}, err
	}

	effectiveMode := adapter.EffectiveMode(plan.Mode)
	receipt := adapter.Receipt{
		ID:        deterministicID("consul-rcpt", plan.ID, string(effectiveMode)),
		PlanID:    plan.ID,
		Adapter:   AdapterName,
		AssetID:   plan.AssetID,
		Target:    plan.Target,
		Mode:      effectiveMode,
		Approver:  plan.Approver,
		AppliedAt: a.now().UTC(),
		Changed:   false,
		Metadata: map[string]string{
			metaLocation: plan.Metadata[metaLocation],
			metaKind:     plan.Metadata[metaKind],
		},
	}

	if len(plan.Changes) == 0 {
		return receipt, nil
	}

	if effectiveMode == adapter.ModePR {
		return a.applyPR(plan, receipt)
	}
	return a.applyDirect(ctx, plan, receipt)
}

func (a *Adapter) applyPR(plan adapter.Plan, receipt adapter.Receipt) (adapter.Receipt, error) {
	outDir := strings.TrimSpace(plan.Metadata[metaOutputDir])
	if outDir == "" {
		outDir = a.outputDir
	}
	if outDir == "" {
		return adapter.Receipt{}, errors.New("output directory is required for pr apply mode")
	}
	outDir = filepath.Clean(outDir)
	if err := os.MkdirAll(outDir, 0o750); err != nil {
		return adapter.Receipt{}, fmt.Errorf("create pr output directory %s: %w", outDir, err)
	}

	ext := ".yaml"
	switch plan.Metadata[metaFormat] {
	case "json":
		ext = ".json"
	case "hcl":
		ext = ".hcl"
	}

	slug := sanitizeSlug(plan.AssetID)
	artifactPath := filepath.Join(outDir, slug+ext)
	patchPath := filepath.Join(outDir, slug+".patch")

	content := plan.Metadata[metaRenderedManifest]
	if content == "" {
		content = plan.Changes[0].After
	}
	patchContent := plan.Diff
	if patchContent == "" {
		patchContent = plan.Changes[0].Diff
	}

	changedContent, err := writeIfDifferent(artifactPath, []byte(content))
	if err != nil {
		return adapter.Receipt{}, err
	}
	changedPatch, err := writeIfDifferent(patchPath, []byte(patchContent))
	if err != nil {
		return adapter.Receipt{}, err
	}

	receipt.Changed = changedContent || changedPatch
	receipt.Artifacts = []string{artifactPath, patchPath}
	receipt.NewState = map[string]string{
		artifactPath: content,
		patchPath:    patchContent,
	}
	return receipt, nil
}

func (a *Adapter) applyDirect(ctx context.Context, plan adapter.Plan, receipt adapter.Receipt) (adapter.Receipt, error) {
	location := plan.Metadata[metaLocation]
	if strings.HasPrefix(location, "mesh:") {
		if a.dynClient == nil {
			return adapter.Receipt{}, errors.New("consul dynamic client is required for direct Mesh CRD apply")
		}
		ns, name, err := parseMeshLocation(location)
		if err != nil {
			return adapter.Receipt{}, err
		}

		currentObj, err := a.getMeshCRD(ctx, ns, name)
		if err != nil {
			return adapter.Receipt{}, err
		}

		updatedObj, changed, err := updateMeshCRDObject(currentObj, plan.DesiredGroups)
		if err != nil {
			return adapter.Receipt{}, err
		}
		if !changed {
			return receipt, nil
		}

		priorJSON, err := currentObj.MarshalJSON()
		if err != nil {
			return adapter.Receipt{}, fmt.Errorf("marshal prior Mesh CRD %s/%s: %w", nsOrCluster(ns), name, err)
		}

		saved, err := a.updateMeshCRD(ctx, ns, updatedObj)
		if err != nil {
			return adapter.Receipt{}, err
		}
		newJSON, err := saved.MarshalJSON()
		if err != nil {
			return adapter.Receipt{}, fmt.Errorf("marshal updated Mesh CRD %s/%s: %w", nsOrCluster(ns), name, err)
		}

		receipt.Changed = true
		receipt.PriorState = map[string]string{
			stateKeyMeshCRD: string(priorJSON),
		}
		receipt.NewState = map[string]string{
			stateKeyMeshCRD: string(newJSON),
		}
		return receipt, nil
	}

	priorState := make(map[string]string, len(plan.Changes))
	newState := make(map[string]string, len(plan.Changes))
	anyChanged := false

	for _, c := range plan.Changes {
		cleaned := filepath.Clean(c.Path)
		// #nosec G304 -- path originates from planned consul config file location.
		currentBytes, err := os.ReadFile(cleaned)
		if err != nil {
			return adapter.Receipt{}, fmt.Errorf("read consul config %s before apply: %w", cleaned, err)
		}
		current := string(currentBytes)
		if current == c.After {
			continue
		}
		priorState[cleaned] = current
		// #nosec G304 -- path originates from planned consul config file location.
		if err := os.WriteFile(cleaned, []byte(c.After), 0o600); err != nil {
			return adapter.Receipt{}, fmt.Errorf("write consul config %s: %w", cleaned, err)
		}
		newState[cleaned] = c.After
		anyChanged = true
	}

	receipt.Changed = anyChanged
	if anyChanged {
		receipt.PriorState = priorState
		receipt.NewState = newState
	}
	return receipt, nil
}

// Rollback restores the exact prior state recorded in Receipt.PriorState.
func (a *Adapter) Rollback(ctx context.Context, r adapter.Receipt) error {
	if ctx == nil {
		return errors.New("consul rollback context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("consul rollback cancelled: %w", err)
	}
	if !r.Changed {
		return nil
	}

	if adapter.EffectiveMode(r.Mode) == adapter.ModePR {
		for _, artifact := range r.Artifacts {
			cleaned := filepath.Clean(artifact)
			if err := os.Remove(cleaned); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("remove pr artifact %s: %w", cleaned, err)
			}
		}
		return nil
	}

	location := r.Metadata[metaLocation]
	if strings.HasPrefix(location, "mesh:") {
		if a.dynClient == nil {
			return errors.New("consul dynamic client is required to roll back Mesh CRD")
		}
		priorJSON, ok := r.PriorState[stateKeyMeshCRD]
		if !ok {
			return errors.New("receipt missing prior Mesh CRD state")
		}

		var priorObj unstructured.Unstructured
		if err := priorObj.UnmarshalJSON([]byte(priorJSON)); err != nil {
			return fmt.Errorf("unmarshal prior Mesh CRD state: %w", err)
		}

		ns := priorObj.GetNamespace()
		currentObj, err := a.getMeshCRD(ctx, ns, priorObj.GetName())
		if err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("get current Mesh CRD during rollback: %w", err)
		}
		if currentObj != nil && currentObj.GetResourceVersion() != "" {
			priorObj.SetResourceVersion(currentObj.GetResourceVersion())
		}
		if _, err := a.updateMeshCRD(ctx, ns, &priorObj); err != nil {
			return fmt.Errorf("restore Mesh CRD %s/%s: %w", nsOrCluster(ns), priorObj.GetName(), err)
		}
		return nil
	}

	if len(r.PriorState) == 0 {
		return errors.New("receipt missing prior config file state")
	}
	paths := make([]string, 0, len(r.PriorState))
	for p := range r.PriorState {
		paths = append(paths, p)
	}
	sort.Strings(paths)

	for _, p := range paths {
		cleaned := filepath.Clean(p)
		// #nosec G304 -- path originates from Receipt.PriorState recorded during Apply.
		if err := os.WriteFile(cleaned, []byte(r.PriorState[p]), 0o600); err != nil {
			return fmt.Errorf("restore consul config %s: %w", cleaned, err)
		}
	}
	return nil
}

func (a *Adapter) getMeshCRD(ctx context.Context, ns, name string) (*unstructured.Unstructured, error) {
	if ns == "" {
		obj, err := a.dynClient.Resource(meshGVR).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return nil, fmt.Errorf("get Mesh CRD %s: %w", name, err)
		}
		return obj, nil
	}
	obj, err := a.dynClient.Resource(meshGVR).Namespace(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("get Mesh CRD %s/%s: %w", ns, name, err)
	}
	return obj, nil
}

func (a *Adapter) updateMeshCRD(ctx context.Context, ns string, obj *unstructured.Unstructured) (*unstructured.Unstructured, error) {
	if ns == "" {
		updated, err := a.dynClient.Resource(meshGVR).Update(ctx, obj, metav1.UpdateOptions{})
		if err != nil {
			return nil, fmt.Errorf("update Mesh CRD %s: %w", obj.GetName(), err)
		}
		return updated, nil
	}
	updated, err := a.dynClient.Resource(meshGVR).Namespace(ns).Update(ctx, obj, metav1.UpdateOptions{})
	if err != nil {
		return nil, fmt.Errorf("update Mesh CRD %s/%s: %w", ns, obj.GetName(), err)
	}
	return updated, nil
}

func parseMeshLocation(loc string) (string, string, error) {
	trimmed := strings.TrimPrefix(loc, "mesh:")
	if !strings.Contains(trimmed, "/") {
		if trimmed == "" {
			return "", "", fmt.Errorf("invalid mesh location %q", loc)
		}
		return "", trimmed, nil
	}
	parts := strings.SplitN(trimmed, "/", 2)
	if parts[1] == "" {
		return "", "", fmt.Errorf("invalid mesh location %q", loc)
	}
	return parts[0], parts[1], nil
}

func nsOrCluster(ns string) string {
	if ns == "" {
		return "cluster"
	}
	return ns
}

func normalizeNamespaces(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, ns := range in {
		trimmed := strings.TrimSpace(ns)
		if trimmed == "" {
			continue
		}
		if _, ok := seen[trimmed]; !ok {
			seen[trimmed] = struct{}{}
			out = append(out, trimmed)
		}
	}
	sort.Strings(out)
	return out
}

func labelsMatch(actual, required map[string]string) bool {
	if len(required) == 0 {
		return true
	}
	for k, v := range required {
		if actual[k] != v {
			return false
		}
	}
	return true
}

func mergeUniqueStrings(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	var out []string
	for _, s := range a {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	for _, s := range b {
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if trimmed := strings.TrimSpace(v); trimmed != "" {
			return trimmed
		}
	}
	return ""
}

func deterministicID(prefix string, parts ...string) string {
	h := sha256.New()
	_, _ = h.Write([]byte(prefix))
	for _, p := range parts {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(p))
	}
	sum := hex.EncodeToString(h.Sum(nil))
	return fmt.Sprintf("%s-%s", prefix, sum[:12])
}

func sanitizeSlug(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	res := strings.Trim(b.String(), "-")
	if res == "" {
		return "consul-manifest"
	}
	return res
}

func writeIfDifferent(path string, content []byte) (bool, error) {
	cleaned := filepath.Clean(path)
	// #nosec G304 -- path is constructed under the caller-specified OutputDir.
	if existing, err := os.ReadFile(cleaned); err == nil && slices.Equal(existing, content) {
		return false, nil
	}
	// #nosec G304 -- path is constructed under the caller-specified OutputDir.
	if err := os.WriteFile(cleaned, content, 0o600); err != nil {
		return false, fmt.Errorf("write artifact %s: %w", cleaned, err)
	}
	return true, nil
}
