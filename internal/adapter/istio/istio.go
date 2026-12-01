// SPDX-License-Identifier: Apache-2.0

// Package istio implements the cagility enforcement adapter for Istio mesh TLS key-exchange configuration.
package istio

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	sigsyaml "sigs.k8s.io/yaml"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/compat"
	"github.com/omarharoun/cagility/internal/groups"
)

const (
	// AdapterName is the unique identifier for the Istio adapter.
	AdapterName = "istio"

	defaultNamespace = "istio-system"
	defaultConfigMap = "istio"
	defaultGroup     = "X25519MLKEM768"
	fallbackGroup    = "X25519"

	stateKeyConfigMap = "configmap.json"
	stateKeyMesh      = "data.mesh"

	metaKind             = "resourceKind"
	metaNamespace        = "namespace"
	metaName             = "name"
	metaLocation         = "location"
	metaEnvoyVersion     = "envoyVersion"
	metaOutputDir        = "outputDir"
	metaSetCompliance    = "setInMeshCompliancePolicy"
	metaRenderedManifest = "renderedManifest"
)

// Option configures an Istio Adapter instance.
type Option func(*Adapter)

// Adapter discovers, plans, applies, and rolls back Istio TLS key-exchange configuration
// across cluster ConfigMaps and local YAML manifests.
type Adapter struct {
	kubeClient             kubernetes.Interface
	manifestDir            string
	manifestPaths          []string
	compatReg              *compat.Registry
	groupReg               *groups.Registry
	now                    func() time.Time
	allowDirect            bool
	outputDir              string
	inMeshCompliancePolicy bool
	defaultIstioVersion    string
	defaultEnvoyVersion    string
}

// New constructs an Istio Adapter configured with the supplied options.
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

// WithKubeClient configures the Kubernetes client used to read and patch Istio ConfigMaps.
func WithKubeClient(client kubernetes.Interface) Option {
	return func(a *Adapter) {
		a.kubeClient = client
	}
}

// WithManifestDir configures a local directory containing Istio YAML manifest files.
func WithManifestDir(dir string) Option {
	return func(a *Adapter) {
		a.manifestDir = strings.TrimSpace(dir)
	}
}

// WithManifestPaths configures explicit local Istio YAML manifest file paths.
func WithManifestPaths(paths ...string) Option {
	return func(a *Adapter) {
		for _, p := range paths {
			if trimmed := strings.TrimSpace(p); trimmed != "" {
				a.manifestPaths = append(a.manifestPaths, filepath.Clean(trimmed))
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

// WithInMeshCompliancePolicy enables setting the Istio control-plane PQC compliance policy
// field/annotation for in-mesh traffic alongside meshConfig.tlsDefaults.ecdhCurves.
func WithInMeshCompliancePolicy(enabled bool) Option {
	return func(a *Adapter) {
		a.inMeshCompliancePolicy = enabled
	}
}

// WithIstioVersion supplies a fallback Istio control-plane version when manifests omit version metadata.
func WithIstioVersion(version string) Option {
	return func(a *Adapter) {
		a.defaultIstioVersion = strings.TrimSpace(version)
	}
}

// WithEnvoyVersion supplies a fallback Envoy proxy version when manifests omit Envoy version metadata.
func WithEnvoyVersion(version string) Option {
	return func(a *Adapter) {
		a.defaultEnvoyVersion = strings.TrimSpace(version)
	}
}

// Name returns the adapter identifier ("istio").
func (a *Adapter) Name() string {
	return AdapterName
}

// Discover reads Istio ConfigMaps (from Kubernetes) and/or local Istio YAML manifests,
// extracting current ecdhCurves and Istio/Envoy versions into adapter Assets.
func (a *Adapter) Discover(ctx context.Context, scope adapter.Scope) ([]adapter.Asset, error) {
	if ctx == nil {
		return nil, errors.New("istio discover context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("istio discover cancelled: %w", err)
	}

	var assets []adapter.Asset

	if a.kubeClient != nil {
		clusterAssets, err := a.discoverConfigMaps(ctx, scope)
		if err != nil {
			return nil, err
		}
		assets = append(assets, clusterAssets...)
	}

	filePaths, explicit, err := a.collectManifestFiles(scope)
	if err != nil {
		return nil, err
	}
	for _, path := range filePaths {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("istio discover cancelled: %w", err)
		}
		asset, ok, err := a.discoverManifestFile(path, scope, explicit)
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

func (a *Adapter) discoverConfigMaps(ctx context.Context, scope adapter.Scope) ([]adapter.Asset, error) {
	namespaces := normalizeNamespaces(scope.Namespaces)
	if len(namespaces) == 0 {
		namespaces = []string{defaultNamespace}
	}

	var assets []adapter.Asset
	for _, ns := range namespaces {
		list, err := a.kubeClient.CoreV1().ConfigMaps(ns).List(ctx, metav1.ListOptions{})
		if err != nil {
			return nil, fmt.Errorf("list configmaps in namespace %q: %w", ns, err)
		}

		istiodVer := a.detectIstiodVersion(ctx, ns)

		for i := range list.Items {
			cm := &list.Items[i]
			if cm.Name != defaultConfigMap && !strings.HasPrefix(cm.Name, defaultConfigMap+"-") {
				continue
			}
			meshYAML, hasMesh := cm.Data["mesh"]
			if !hasMesh {
				continue
			}
			if !labelsMatch(cm.Labels, scope.Labels) {
				continue
			}

			curves, hasComp, err := parseMeshConfigYAML([]byte(meshYAML))
			if err != nil {
				return nil, fmt.Errorf("parse configmap %s/%s mesh yaml: %w", cm.Namespace, cm.Name, err)
			}

			istioVer := extractIstioVersion(cm.Labels, cm.Annotations)
			if istioVer == "" {
				istioVer = istiodVer
			}
			if istioVer == "" {
				istioVer = strings.TrimSpace(scope.Metadata["istioVersion"])
			}
			if istioVer == "" {
				istioVer = a.defaultIstioVersion
			}

			envoyVer := extractEnvoyVersion(cm.Labels, cm.Annotations)
			if envoyVer == "" {
				envoyVer = strings.TrimSpace(scope.Metadata[metaEnvoyVersion])
			}
			if envoyVer == "" {
				envoyVer = a.defaultEnvoyVersion
			}

			meta := map[string]string{
				metaKind:      string(kindConfigMap),
				metaNamespace: cm.Namespace,
				metaName:      cm.Name,
			}
			if envoyVer != "" {
				meta[metaEnvoyVersion] = envoyVer
			}
			if hasComp || cm.Annotations[complianceAnnotationKey] == complianceAnnotationVal {
				meta["inMeshCompliancePolicy"] = "true"
			}

			loc := fmt.Sprintf("configmap:%s/%s", cm.Namespace, cm.Name)
			assets = append(assets, adapter.Asset{
				ID:               fmt.Sprintf("istio:configmap:%s/%s", cm.Namespace, cm.Name),
				Adapter:          AdapterName,
				Kind:             string(kindConfigMap),
				Target:           fmt.Sprintf("%s/%s", cm.Namespace, cm.Name),
				Namespace:        cm.Namespace,
				Service:          cm.Name,
				Labels:           maps.Clone(cm.Labels),
				Exposure:         "mesh",
				Component:        AdapterName,
				ComponentVersion: istioVer,
				CurrentGroups:    curves,
				Location:         loc,
				Metadata:         meta,
			})
		}
	}
	return assets, nil
}

func (a *Adapter) detectIstiodVersion(ctx context.Context, ns string) string {
	dep, err := a.kubeClient.AppsV1().Deployments(ns).Get(ctx, "istiod", metav1.GetOptions{})
	if err != nil {
		return ""
	}
	for _, c := range dep.Spec.Template.Spec.Containers {
		if ver := parseImageVersionTag(c.Image); ver != "" {
			return ver
		}
	}
	return ""
}

func (a *Adapter) collectManifestFiles(scope adapter.Scope) ([]string, bool, error) {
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
	explicit := len(a.manifestPaths) > 0
	for _, p := range a.manifestPaths {
		if _, ok := seen[p]; !ok {
			seen[p] = struct{}{}
			files = append(files, p)
		}
	}

	if a.manifestDir != "" {
		entries, err := os.ReadDir(filepath.Clean(a.manifestDir))
		if err != nil {
			return nil, false, fmt.Errorf("read manifest directory %s: %w", a.manifestDir, err)
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if ext != ".yaml" && ext != ".yml" {
				continue
			}
			full := filepath.Clean(filepath.Join(a.manifestDir, entry.Name()))
			if _, ok := seen[full]; !ok {
				seen[full] = struct{}{}
				files = append(files, full)
			}
		}
	}

	sort.Strings(files)
	return files, explicit, nil
}

func (a *Adapter) discoverManifestFile(path string, scope adapter.Scope, failOnUnrelated bool) (adapter.Asset, bool, error) {
	cleaned := filepath.Clean(path)
	// #nosec G304 -- path originates from configured manifest directory or explicit caller paths.
	data, err := os.ReadFile(cleaned)
	if err != nil {
		return adapter.Asset{}, false, fmt.Errorf("read istio manifest %s: %w", cleaned, err)
	}

	pm, err := parseManifestBytes(data)
	if err != nil {
		if !failOnUnrelated {
			return adapter.Asset{}, false, nil
		}
		return adapter.Asset{}, false, fmt.Errorf("parse istio manifest %s: %w", cleaned, err)
	}

	ns := pm.namespace
	if len(scope.Namespaces) > 0 && ns != "" && !slices.Contains(scope.Namespaces, ns) {
		return adapter.Asset{}, false, nil
	}
	if !labelsMatch(pm.labels, scope.Labels) {
		return adapter.Asset{}, false, nil
	}

	istioVer := pm.istioVersion
	if istioVer == "" {
		istioVer = strings.TrimSpace(scope.Metadata["istioVersion"])
	}
	if istioVer == "" {
		istioVer = a.defaultIstioVersion
	}

	envoyVer := pm.envoyVersion
	if envoyVer == "" {
		envoyVer = strings.TrimSpace(scope.Metadata[metaEnvoyVersion])
	}
	if envoyVer == "" {
		envoyVer = a.defaultEnvoyVersion
	}

	name := pm.name
	if name == "" {
		name = filepath.Base(cleaned)
	}
	target := cleaned
	if ns != "" && pm.name != "" {
		target = fmt.Sprintf("%s/%s", ns, pm.name)
	}

	meta := map[string]string{
		metaKind:     string(pm.kind),
		metaLocation: cleaned,
	}
	if ns != "" {
		meta[metaNamespace] = ns
	}
	if pm.name != "" {
		meta[metaName] = pm.name
	}
	if envoyVer != "" {
		meta[metaEnvoyVersion] = envoyVer
	}
	if pm.hasCompliancePol {
		meta["inMeshCompliancePolicy"] = "true"
	}

	return adapter.Asset{
		ID:               fmt.Sprintf("istio:file:%s", cleaned),
		Adapter:          AdapterName,
		Kind:             string(pm.kind),
		Target:           target,
		Namespace:        ns,
		Service:          name,
		Labels:           maps.Clone(pm.labels),
		Exposure:         "mesh",
		Component:        AdapterName,
		ComponentVersion: istioVer,
		CurrentGroups:    pm.currentCurves,
		Location:         cleaned,
		Metadata:         meta,
	}, true, nil
}

// Plan computes a pure, deterministic change plan for the supplied Istio Asset without
// writing to Kubernetes or the filesystem.
func (a *Adapter) Plan(ctx context.Context, desired adapter.Desired) (adapter.Plan, error) {
	if ctx == nil {
		return adapter.Plan{}, errors.New("istio plan context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return adapter.Plan{}, fmt.Errorf("istio plan cancelled: %w", err)
	}

	desiredCurves, err := a.resolveDesiredCurves(desired.Groups, desired.KeepFallback)
	if err != nil {
		return adapter.Plan{}, err
	}

	prechecks, err := a.validateCompat(desired, desiredCurves)
	if err != nil {
		return adapter.Plan{}, err
	}

	setCompliance := a.inMeshCompliancePolicy || strings.EqualFold(desired.Asset.Metadata["inMeshCompliancePolicy"], "true")

	effectiveMode := adapter.EffectiveMode(desired.Mode)
	planMeta := map[string]string{
		metaLocation: desired.Asset.Location,
	}
	if strings.TrimSpace(desired.OutputDir) != "" {
		planMeta[metaOutputDir] = strings.TrimSpace(desired.OutputDir)
	}
	if setCompliance {
		planMeta[metaSetCompliance] = "true"
	}

	var changes []adapter.Change
	var combinedDiff strings.Builder

	if strings.HasPrefix(desired.Asset.Location, "configmap:") {
		cmChanges, renderedManifest, cmMeta, err := a.planConfigMap(ctx, desired.Asset, desiredCurves, setCompliance)
		if err != nil {
			return adapter.Plan{}, err
		}
		changes = cmChanges
		maps.Copy(planMeta, cmMeta)
		if renderedManifest != "" {
			planMeta[metaRenderedManifest] = renderedManifest
		}
	} else if desired.Asset.Location != "" {
		fileChanges, err := a.planManifestFile(desired.Asset.Location, desiredCurves, setCompliance)
		if err != nil {
			return adapter.Plan{}, err
		}
		changes = fileChanges
	} else {
		return adapter.Plan{}, errors.New("istio asset location must not be empty")
	}

	for _, c := range changes {
		combinedDiff.WriteString(c.Diff)
	}

	if !desired.KeepFallback {
		prechecks = append(prechecks, adapter.Precheck{
			Kind:        "probe",
			Description: "Probe downstream peers in pq-only mode before dropping classical X25519 fallback",
			Required:    true,
		})
	}

	riskLevel := "low"
	if !desired.KeepFallback {
		riskLevel = "medium"
	}

	plan := adapter.Plan{
		ID:                   deterministicID("istio-plan", desired.Asset.ID, string(effectiveMode), strings.Join(desiredCurves, ",")),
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
		RollbackSummary:      fmt.Sprintf("Restore exact prior Istio ecdhCurves configuration for %s from Receipt.PriorState", desired.Asset.Target),
		AllowUnknownVersions: desired.AllowUnknownVersions,
		Metadata:             planMeta,
	}
	return plan, nil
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
	istioVer := strings.TrimSpace(desired.Asset.ComponentVersion)
	envoyVer := strings.TrimSpace(desired.Asset.Metadata[metaEnvoyVersion])

	for _, group := range curves {
		res, err := reg.Check(AdapterName, istioVer, group)
		if err != nil {
			return nil, fmt.Errorf("compat check istio %q for %s: %w", istioVer, group, err)
		}
		switch res.Status {
		case compat.StatusSupported:
			prechecks = append(prechecks, adapter.Precheck{
				Kind:        "compat",
				Description: res.Reason,
				Required:    true,
			})
		case compat.StatusUnsupported:
			return nil, fmt.Errorf("istio version check failed: %s", res.Reason)
		case compat.StatusUnknown:
			if !desired.AllowUnknownVersions {
				return nil, fmt.Errorf("istio version check failed closed: %s", res.Reason)
			}
			prechecks = append(prechecks, adapter.Precheck{
				Kind:        "compat-override",
				Description: fmt.Sprintf("AllowUnknownVersions enabled: %s", res.Reason),
				Required:    false,
			})
		}

		if envoyVer != "" {
			eres, err := reg.Check("envoy", envoyVer, group)
			if err != nil {
				return nil, fmt.Errorf("compat check envoy %q for %s: %w", envoyVer, group, err)
			}
			switch eres.Status {
			case compat.StatusSupported:
				prechecks = append(prechecks, adapter.Precheck{
					Kind:        "compat",
					Description: eres.Reason,
					Required:    true,
				})
			case compat.StatusUnsupported:
				return nil, fmt.Errorf("envoy version check failed: %s", eres.Reason)
			case compat.StatusUnknown:
				if !desired.AllowUnknownVersions {
					return nil, fmt.Errorf("envoy version check failed closed: %s", eres.Reason)
				}
				prechecks = append(prechecks, adapter.Precheck{
					Kind:        "compat-override",
					Description: fmt.Sprintf("AllowUnknownVersions enabled: %s", eres.Reason),
					Required:    false,
				})
			}
		}
	}

	return prechecks, nil
}

func (a *Adapter) planConfigMap(
	ctx context.Context,
	asset adapter.Asset,
	desiredCurves []string,
	setCompliance bool,
) ([]adapter.Change, string, map[string]string, error) {
	if a.kubeClient == nil {
		return nil, "", nil, errors.New("istio kubernetes client is required for ConfigMap assets")
	}
	ns, name, err := parseConfigMapLocation(asset.Location)
	if err != nil {
		return nil, "", nil, err
	}

	cm, err := a.kubeClient.CoreV1().ConfigMaps(ns).Get(ctx, name, metav1.GetOptions{})
	if err != nil {
		return nil, "", nil, fmt.Errorf("get configmap %s/%s: %w", ns, name, err)
	}

	beforeMesh := cm.Data["mesh"]
	afterMesh, err := updateMeshYAMLString(beforeMesh, desiredCurves, setCompliance)
	if err != nil {
		return nil, "", nil, fmt.Errorf("compute updated mesh yaml for %s/%s: %w", ns, name, err)
	}

	needsAnnotation := setCompliance && cm.Annotations[complianceAnnotationKey] != complianceAnnotationVal
	meta := map[string]string{
		metaKind:      string(kindConfigMap),
		metaNamespace: ns,
		metaName:      name,
	}

	if beforeMesh == afterMesh && !needsAnnotation {
		return nil, "", meta, nil
	}

	diffPath := fmt.Sprintf("configmaps/%s/%s/mesh.yaml", ns, name)
	diff := adapter.UnifiedDiff(diffPath, beforeMesh, afterMesh)

	cmCopy := cm.DeepCopy()
	if cmCopy.Data == nil {
		cmCopy.Data = make(map[string]string)
	}
	cmCopy.Data["mesh"] = afterMesh
	if setCompliance {
		if cmCopy.Annotations == nil {
			cmCopy.Annotations = make(map[string]string)
		}
		cmCopy.Annotations[complianceAnnotationKey] = complianceAnnotationVal
	}
	renderedBytes, err := sigsyaml.Marshal(cmCopy)
	if err != nil {
		return nil, "", nil, fmt.Errorf("render patched configmap %s/%s yaml: %w", ns, name, err)
	}

	if diff == "" && needsAnnotation {
		beforeYAML, err := sigsyaml.Marshal(cm)
		if err != nil {
			return nil, "", nil, fmt.Errorf("render prior configmap %s/%s yaml: %w", ns, name, err)
		}
		diff = adapter.UnifiedDiff(fmt.Sprintf("configmaps/%s/%s/configmap.yaml", ns, name), string(beforeYAML), string(renderedBytes))
	}

	changes := []adapter.Change{
		{
			Path:   diffPath,
			Before: beforeMesh,
			After:  afterMesh,
			Diff:   diff,
		},
	}
	return changes, string(renderedBytes), meta, nil
}

func (a *Adapter) planManifestFile(location string, desiredCurves []string, setCompliance bool) ([]adapter.Change, error) {
	cleaned := filepath.Clean(location)
	// #nosec G304 -- location is a manifest path discovered or configured by the caller.
	beforeBytes, err := os.ReadFile(cleaned)
	if err != nil {
		return nil, fmt.Errorf("read istio manifest %s: %w", cleaned, err)
	}

	afterBytes, err := updateManifestBytes(beforeBytes, desiredCurves, setCompliance)
	if err != nil {
		return nil, fmt.Errorf("compute updated manifest %s: %w", cleaned, err)
	}

	before := string(beforeBytes)
	after := string(afterBytes)
	if before == after {
		return nil, nil
	}

	return []adapter.Change{
		{
			Path:   cleaned,
			Before: before,
			After:  after,
			Diff:   adapter.UnifiedDiff(cleaned, before, after),
		},
	}, nil
}

// Apply executes the supplied Plan. ModePR (default) writes reviewable manifest and patch
// artifacts to OutputDir without mutating cluster or source files. ModeDirect requires
// WithAllowDirect(true) and a non-empty Approver. Apply is idempotent.
func (a *Adapter) Apply(ctx context.Context, plan adapter.Plan) (adapter.Receipt, error) {
	if ctx == nil {
		return adapter.Receipt{}, errors.New("istio apply context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return adapter.Receipt{}, fmt.Errorf("istio apply cancelled: %w", err)
	}

	if err := adapter.ValidateApplyAuth(plan.Mode, plan.Approver, a.allowDirect); err != nil {
		return adapter.Receipt{}, err
	}

	effectiveMode := adapter.EffectiveMode(plan.Mode)
	appliedAt := a.now().UTC()

	receipt := adapter.Receipt{
		ID:        deterministicID("istio-rcpt", plan.ID, string(effectiveMode)),
		PlanID:    plan.ID,
		Adapter:   AdapterName,
		AssetID:   plan.AssetID,
		Target:    plan.Target,
		Mode:      effectiveMode,
		Approver:  plan.Approver,
		AppliedAt: appliedAt,
		Changed:   false,
		Metadata: map[string]string{
			metaLocation: plan.Metadata[metaLocation],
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

	slug := sanitizeSlug(plan.AssetID)
	manifestPath := filepath.Join(outDir, slug+".yaml")
	patchPath := filepath.Join(outDir, slug+".patch")

	manifestContent := plan.Metadata[metaRenderedManifest]
	if manifestContent == "" {
		manifestContent = plan.Changes[0].After
	}
	patchContent := plan.Diff
	if patchContent == "" {
		patchContent = plan.Changes[0].Diff
	}

	changedManifest, err := writeIfDifferent(manifestPath, []byte(manifestContent))
	if err != nil {
		return adapter.Receipt{}, err
	}
	changedPatch, err := writeIfDifferent(patchPath, []byte(patchContent))
	if err != nil {
		return adapter.Receipt{}, err
	}

	receipt.Changed = changedManifest || changedPatch
	receipt.Artifacts = []string{manifestPath, patchPath}
	receipt.NewState = map[string]string{
		manifestPath: manifestContent,
		patchPath:    patchContent,
	}
	return receipt, nil
}

func (a *Adapter) applyDirect(ctx context.Context, plan adapter.Plan, receipt adapter.Receipt) (adapter.Receipt, error) {
	location := plan.Metadata[metaLocation]
	if strings.HasPrefix(location, "configmap:") {
		if a.kubeClient == nil {
			return adapter.Receipt{}, errors.New("istio kubernetes client is required for direct ConfigMap apply")
		}
		ns, name, err := parseConfigMapLocation(location)
		if err != nil {
			return adapter.Receipt{}, err
		}

		cm, err := a.kubeClient.CoreV1().ConfigMaps(ns).Get(ctx, name, metav1.GetOptions{})
		if err != nil {
			return adapter.Receipt{}, fmt.Errorf("get configmap %s/%s: %w", ns, name, err)
		}

		change := plan.Changes[0]
		setComp := strings.EqualFold(plan.Metadata[metaSetCompliance], "true")
		currentMesh := cm.Data["mesh"]
		annotationAlreadySet := !setComp || cm.Annotations[complianceAnnotationKey] == complianceAnnotationVal
		if currentMesh == change.After && annotationAlreadySet {
			return receipt, nil
		}

		priorJSON, err := json.Marshal(cm)
		if err != nil {
			return adapter.Receipt{}, fmt.Errorf("marshal prior configmap %s/%s: %w", ns, name, err)
		}

		cmCopy := cm.DeepCopy()
		if cmCopy.Data == nil {
			cmCopy.Data = make(map[string]string)
		}
		cmCopy.Data["mesh"] = change.After
		if setComp {
			if cmCopy.Annotations == nil {
				cmCopy.Annotations = make(map[string]string)
			}
			cmCopy.Annotations[complianceAnnotationKey] = complianceAnnotationVal
		}

		updated, err := a.kubeClient.CoreV1().ConfigMaps(ns).Update(ctx, cmCopy, metav1.UpdateOptions{})
		if err != nil {
			return adapter.Receipt{}, fmt.Errorf("update configmap %s/%s: %w", ns, name, err)
		}

		receipt.Changed = true
		receipt.PriorState = map[string]string{
			stateKeyConfigMap: string(priorJSON),
			stateKeyMesh:      currentMesh,
		}
		receipt.NewState = map[string]string{
			stateKeyMesh: updated.Data["mesh"],
		}
		return receipt, nil
	}

	// Local manifest file direct update.
	priorState := make(map[string]string, len(plan.Changes))
	newState := make(map[string]string, len(plan.Changes))
	anyChanged := false

	for _, c := range plan.Changes {
		cleaned := filepath.Clean(c.Path)
		// #nosec G304 -- path originates from planned manifest file location.
		currentBytes, err := os.ReadFile(cleaned)
		if err != nil {
			return adapter.Receipt{}, fmt.Errorf("read manifest %s before apply: %w", cleaned, err)
		}
		current := string(currentBytes)
		if current == c.After {
			continue
		}
		priorState[cleaned] = current
		// #nosec G304 -- path originates from planned manifest file location.
		if err := os.WriteFile(cleaned, []byte(c.After), 0o600); err != nil {
			return adapter.Receipt{}, fmt.Errorf("write manifest %s: %w", cleaned, err)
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
		return errors.New("istio rollback context must not be nil")
	}
	if err := ctx.Err(); err != nil {
		return fmt.Errorf("istio rollback cancelled: %w", err)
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
	if strings.HasPrefix(location, "configmap:") {
		if a.kubeClient == nil {
			return errors.New("istio kubernetes client is required to roll back ConfigMap")
		}
		priorJSON, ok := r.PriorState[stateKeyConfigMap]
		if !ok {
			return errors.New("receipt missing prior ConfigMap state")
		}
		var priorCM corev1.ConfigMap
		if err := json.Unmarshal([]byte(priorJSON), &priorCM); err != nil {
			return fmt.Errorf("unmarshal prior ConfigMap state: %w", err)
		}

		currentCM, err := a.kubeClient.CoreV1().ConfigMaps(priorCM.Namespace).Get(ctx, priorCM.Name, metav1.GetOptions{})
		if err != nil && !apierrors.IsNotFound(err) {
			return fmt.Errorf("get current configmap %s/%s during rollback: %w", priorCM.Namespace, priorCM.Name, err)
		}
		if currentCM != nil {
			priorCM.ResourceVersion = currentCM.ResourceVersion
		}
		if _, err := a.kubeClient.CoreV1().ConfigMaps(priorCM.Namespace).Update(ctx, &priorCM, metav1.UpdateOptions{}); err != nil {
			return fmt.Errorf("restore configmap %s/%s: %w", priorCM.Namespace, priorCM.Name, err)
		}
		return nil
	}

	if len(r.PriorState) == 0 {
		return errors.New("receipt missing prior file state")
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
			return fmt.Errorf("restore manifest %s: %w", cleaned, err)
		}
	}
	return nil
}

func parseConfigMapLocation(loc string) (string, string, error) {
	trimmed := strings.TrimPrefix(loc, "configmap:")
	parts := strings.SplitN(trimmed, "/", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return "", "", fmt.Errorf("invalid configmap location %q", loc)
	}
	return parts[0], parts[1], nil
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

func parseImageVersionTag(image string) string {
	trimmed := strings.TrimSpace(image)
	if trimmed == "" {
		return ""
	}
	if idx := strings.IndexByte(trimmed, '@'); idx >= 0 {
		trimmed = trimmed[:idx]
	}
	lastSlash := strings.LastIndexByte(trimmed, '/')
	colon := strings.LastIndexByte(trimmed, ':')
	if colon <= lastSlash || colon+1 >= len(trimmed) {
		return ""
	}
	tag := trimmed[colon+1:]
	if strings.EqualFold(tag, "latest") {
		return ""
	}
	if _, err := compat.ParseVersion(tag); err != nil {
		return ""
	}
	return tag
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
		return "istio-manifest"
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
