// SPDX-License-Identifier: Apache-2.0

package cli

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"

	"github.com/omarharoun/cagility/internal/adapter"
	"github.com/omarharoun/cagility/internal/adapter/consul"
	"github.com/omarharoun/cagility/internal/adapter/istio"
	"github.com/omarharoun/cagility/internal/adapter/opensslpolicy"
	"github.com/omarharoun/cagility/internal/adapter/prbot"
	"github.com/omarharoun/cagility/internal/compat"
	"github.com/omarharoun/cagility/internal/discover"
)

func checkGoRuntimeCompat(goVersion string, stderr io.Writer) {
	if strings.TrimSpace(goVersion) == "" {
		goVersion = runtime.Version()
	}
	res, err := compat.Check("go", goVersion, "X25519MLKEM768")
	if err != nil {
		_, _ = fmt.Fprintf(stderr, "warning: could not check Go runtime %s compatibility for X25519MLKEM768: %v\n", goVersion, err)
		return
	}
	if res.Status != compat.StatusSupported {
		_, _ = fmt.Fprintf(stderr, "warning: Go runtime %s is %s for X25519MLKEM768 (%s)\n", goVersion, res.Status, res.Reason)
	}
}

func clockFunc(cfg *cliConfig) func() time.Time {
	if cfg != nil && cfg.now != nil {
		return cfg.now
	}
	return func() time.Time { return time.Now().UTC() }
}

func loadKubeClients(cfg *cliConfig, kubeContext string) (kubernetes.Interface, dynamic.Interface, error) {
	loader := discover.LoadKubeClients
	if cfg != nil && cfg.kubeLoader != nil {
		loader = cfg.kubeLoader
	}
	return loader(kubeContext)
}

func writeOutputFile(outPath string, data []byte) error {
	cleaned := filepath.Clean(outPath)
	dir := filepath.Dir(cleaned)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return fmt.Errorf("create output directory %s: %w", dir, err)
		}
	}
	// #nosec G304 -- outPath is an explicit CLI --out destination.
	if err := os.WriteFile(cleaned, data, 0o600); err != nil {
		return fmt.Errorf("write output file %s: %w", cleaned, err)
	}
	return nil
}

func readInputFile(path string) ([]byte, error) {
	cleaned := filepath.Clean(path)
	// #nosec G304 -- path is an explicit CLI input file path.
	data, err := os.ReadFile(cleaned)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", cleaned, err)
	}
	return data, nil
}

func buildAdapterRegistry(
	cfg *cliConfig,
	kubeContext string,
	loadKube bool,
	outDir string,
	allowDirect bool,
) (*adapter.Registry, error) {
	nowFn := clockFunc(cfg)

	var kubeClient kubernetes.Interface
	var dynClient dynamic.Interface
	if loadKube {
		kc, dc, err := loadKubeClients(cfg, kubeContext)
		if err != nil {
			return nil, fmt.Errorf("load kubernetes clients: %w", err)
		}
		kubeClient = kc
		dynClient = dc
	}

	reg := adapter.NewRegistry()

	istioOpts := []istio.Option{
		istio.WithClock(nowFn),
		istio.WithAllowDirect(allowDirect),
	}
	if kubeClient != nil {
		istioOpts = append(istioOpts, istio.WithKubeClient(kubeClient))
	}
	if outDir != "" {
		istioOpts = append(istioOpts, istio.WithOutputDir(outDir))
	}

	consulOpts := []consul.Option{
		consul.WithClock(nowFn),
		consul.WithAllowDirect(allowDirect),
	}
	if dynClient != nil {
		consulOpts = append(consulOpts, consul.WithDynamicClient(dynClient))
	}
	if outDir != "" {
		consulOpts = append(consulOpts, consul.WithOutputDir(outDir))
	}

	prbotOpts := []prbot.Option{
		prbot.WithClock(nowFn),
		prbot.WithAllowDirect(allowDirect),
	}
	if outDir != "" {
		prbotOpts = append(prbotOpts, prbot.WithOutputDir(outDir))
	}

	adapters := []adapter.Adapter{
		istio.New(istioOpts...),
		consul.New(consulOpts...),
		opensslpolicy.New(opensslpolicy.WithClock(nowFn)),
		prbot.New(prbotOpts...),
	}
	for _, a := range adapters {
		if err := reg.Register(a); err != nil {
			return nil, err
		}
	}
	return reg, nil
}
