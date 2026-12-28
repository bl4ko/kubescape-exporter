package client

import (
	"fmt"
	"log/slog"

	spdxclient "github.com/kubescape/storage/pkg/generated/clientset/versioned"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

type Client struct {
	Clientset spdxclient.Interface
}

func New(kubeconfig string) (*Client, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		slog.Info("in-cluster config not available, falling back to kubeconfig", "path", kubeconfig)
		cfg, err = clientcmd.BuildConfigFromFlags("", kubeconfig)
		if err != nil {
			return nil, fmt.Errorf("building kubeconfig: %w", err)
		}
	}

	cs, err := spdxclient.NewForConfig(cfg)
	if err != nil {
		return nil, fmt.Errorf("creating kubescape clientset: %w", err)
	}

	return &Client{Clientset: cs}, nil
}
