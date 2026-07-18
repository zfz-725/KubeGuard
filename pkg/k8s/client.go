// Package k8s provides Kubernetes integration for KubeGuard.
// Uses client-go for Pod watching and dynamic informer for CRD watching.
package k8s

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	containerd "github.com/containerd/containerd/v2/client"
	"github.com/containerd/containerd/v2/pkg/namespaces"

	"github.com/kubeguard/kubeguard/pkg/log"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/informers"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/cache"
	"k8s.io/client-go/tools/clientcmd"
)

// ============================================================
// GVRs
// ============================================================

var (
	kgpGVR = schema.GroupVersionResource{
		Group:    "security.kubeguard.io",
		Version:  "v1alpha1",
		Resource: "kubeguardpolicies",
	}
	kgcpGVR = schema.GroupVersionResource{
		Group:    "security.kubeguard.io",
		Version:  "v1alpha1",
		Resource: "kubeguardclusterpolicies",
	}
)

// ============================================================
// Client
// ============================================================

type Client struct {
	kubeconfig    string
	log           *log.ComponentLogger
	clientset     *kubernetes.Clientset
	dynamicClient dynamic.Interface
	config        *rest.Config
	procRoot      string
	nodeName      string // only process pods on this node

	// containerd client for namespace extraction (replaces /proc scanning)
	containerdClient *containerd.Client
}

func NewClient(kubeconfig string) *Client {
	return &Client{
		kubeconfig: kubeconfig,
		log:        log.Component("k8s"),
		procRoot:   "/host-proc",
		nodeName:   os.Getenv("NODE_NAME"),
	}
}

func (c *Client) Init() error {
	var config *rest.Config
	var err error

	if c.kubeconfig != "" {
		config, err = clientcmd.BuildConfigFromFlags("", c.kubeconfig)
	} else {
		config, err = rest.InClusterConfig()
	}
	if err != nil {
		return fmt.Errorf("creating k8s config: %w", err)
	}
	config.Timeout = 30 * time.Second
	c.config = config

	clientset, err := kubernetes.NewForConfig(config)
	if err != nil {
		return fmt.Errorf("creating k8s clientset: %w", err)
	}
	c.clientset = clientset

	dynClient, err := dynamic.NewForConfig(config)
	if err != nil {
		return fmt.Errorf("creating dynamic client: %w", err)
	}
	c.dynamicClient = dynClient

	// Initialize containerd client for namespace extraction
	c.initContainerd()

	c.log.Info("K8s client connected to %s", config.Host)
	return nil
}

// initContainerd initializes the containerd client.
// Non-fatal — falls back to /proc scanning if unavailable.
func (c *Client) initContainerd() {
	ctrdClient, err := containerd.New("/run/containerd/containerd.sock")
	if err != nil {
		c.log.Warn("Containerd not available (%v), falling back to /proc scanning", err)
		return
	}
	c.containerdClient = ctrdClient
	c.log.Debug("Containerd client connected")
}

// ============================================================
// Pod Watcher
// ============================================================

type PodEvent struct {
	Type       string            `json:"type"`
	PodName    string            `json:"podName"`
	Namespace  string            `json:"namespace"`
	UID        string            `json:"uid"`
	Labels     map[string]string `json:"labels"`
	Containers []ContainerInfo   `json:"containers"`
}

type ContainerInfo struct {
	ContainerID string `json:"containerID"`
	Name        string `json:"name"`
}

func (c *Client) WatchPods(handler func(string, []byte), stopCh chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()

	factory := informers.NewSharedInformerFactory(c.clientset, 0)
	informer := factory.Core().V1().Pods().Informer()

	informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc: func(obj interface{}) {
			c.handlePod("ADDED", obj.(*corev1.Pod), handler)
		},
		UpdateFunc: func(_, obj interface{}) {
			c.handlePod("MODIFIED", obj.(*corev1.Pod), handler)
		},
		DeleteFunc: func(obj interface{}) {
			if pod, ok := obj.(*corev1.Pod); ok {
				c.handlePod("DELETED", pod, handler)
			}
		},
	})

	informer.Run(stopCh)
}

func (c *Client) handlePod(eventType string, pod *corev1.Pod, handler func(string, []byte)) {
	// Only process pods scheduled on this node
	if c.nodeName != "" && pod.Spec.NodeName != c.nodeName {
		return
	}
	containers := []ContainerInfo{}
	for _, cs := range pod.Status.ContainerStatuses {
		cid := cleanContainerID(cs.ContainerID)
		if cid == "" {
			continue
		}
		containers = append(containers, ContainerInfo{ContainerID: cid, Name: cs.Name})
	}

	labels := map[string]string{}
	for k, v := range pod.Labels {
		labels[k] = v
	}

	event := PodEvent{
		Type:       eventType,
		PodName:    pod.Name,
		Namespace:  pod.Namespace,
		UID:        string(pod.UID),
		Labels:     labels,
		Containers: containers,
	}

	data, _ := json.Marshal(event)
	handler(eventType, data)
}

func cleanContainerID(raw string) string {
	if idx := strings.LastIndex(raw, "://"); idx >= 0 {
		return raw[idx+3:]
	}
	return raw
}

// ============================================================
// CRD Watcher (KubeGuardPolicy + KubeGuardClusterPolicy)
// ============================================================

// WatchPolicies watches both KubeGuardPolicy and KubeGuardClusterPolicy CRDs.
func (c *Client) WatchPolicies(handler func(string, []byte), stopCh chan struct{}, wg *sync.WaitGroup) {
	defer wg.Done()

	factory := dynamicinformer.NewFilteredDynamicSharedInformerFactory(c.dynamicClient, 0, metav1.NamespaceAll, nil)

	// KubeGuardPolicy (namespace-scoped)
	kgpInformer := factory.ForResource(kgpGVR).Informer()
	kgpInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj interface{}) { c.handleCRD("ADDED", obj, handler) },
		UpdateFunc: func(_, obj interface{}) { c.handleCRD("MODIFIED", obj, handler) },
		DeleteFunc: func(obj interface{}) { c.handleCRD("DELETED", obj, handler) },
	})

	// KubeGuardClusterPolicy (cluster-scoped)
	kgcpInformer := factory.ForResource(kgcpGVR).Informer()
	kgcpInformer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    func(obj interface{}) { c.handleCRD("ADDED", obj, handler) },
		UpdateFunc: func(_, obj interface{}) { c.handleCRD("MODIFIED", obj, handler) },
		DeleteFunc: func(obj interface{}) { c.handleCRD("DELETED", obj, handler) },
	})

	c.log.Info("CRD watcher started (KubeGuardPolicy + KubeGuardClusterPolicy)")
	factory.Start(stopCh)
	<-stopCh
}

func (c *Client) handleCRD(eventType string, obj interface{}, handler func(string, []byte)) {
	unstr, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return
	}

	// Serialize to JSON and pass to handler (policy.go will unmarshal)
	data, err := unstr.MarshalJSON()
	if err != nil {
		c.log.Warn("Failed to marshal CRD: %v", err)
		return
	}

	c.log.Debug("CRD %s: %s/%s", eventType, unstr.GetNamespace(), unstr.GetName())
	handler(eventType, data)
}

// ============================================================
// Namespace Extraction
// ============================================================

// GetContainerNamespace returns the pidns and mntns inodes for a container.
// Tries containerd API first; falls back to /proc scanning if unavailable.
func (c *Client) GetContainerNamespace(containerID string) (pidns, mntns uint32, err error) {
	// 1. Try containerd API (fast path — direct container PID lookup)
	if c.containerdClient != nil {
		pidns, mntns, err = c.getNsViaContainerd(containerID)
		if err == nil {
			return pidns, mntns, nil
		}
		c.log.Debug("Containerd lookup failed for %s (%v), falling back to /proc", containerID, err)
	}

	// 2. Fallback: scan /proc (works with any container runtime)
	return c.getNsViaProc(containerID)
}

// getNsViaContainerd resolves namespace inodes via the containerd API.
func (c *Client) getNsViaContainerd(containerID string) (uint32, uint32, error) {
	ctx := namespaces.WithNamespace(context.Background(), "k8s.io")

	container, err := c.containerdClient.LoadContainer(ctx, containerID)
	if err != nil {
		return 0, 0, fmt.Errorf("load container: %w", err)
	}

	task, err := container.Task(ctx, nil)
	if err != nil {
		return 0, 0, fmt.Errorf("get task: %w", err)
	}

	pid := task.Pid()
	pidStr := strconv.Itoa(int(pid))

	pidNS, err := readNSInode(filepath.Join(c.procRoot, pidStr, "ns", "pid"))
	if err != nil {
		return 0, 0, fmt.Errorf("read pid ns: %w", err)
	}
	mntNS, err := readNSInode(filepath.Join(c.procRoot, pidStr, "ns", "mnt"))
	if err != nil {
		return 0, 0, fmt.Errorf("read mnt ns: %w", err)
	}

	return uint32(pidNS), uint32(mntNS), nil
}

// getNsViaProc scans /proc to find a container by cgroup matching and reads its namespace inodes.
func (c *Client) getNsViaProc(containerID string) (uint32, uint32, error) {
	entries, err := os.ReadDir(c.procRoot)
	if err != nil {
		return 0, 0, fmt.Errorf("reading %s: %w", c.procRoot, err)
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		pid := entry.Name()
		if !isNumeric(pid) {
			continue
		}

		cgroupPath := filepath.Join(c.procRoot, pid, "cgroup")
		cgroupData, err := os.ReadFile(cgroupPath)
		if err != nil {
			continue
		}
		if !strings.Contains(string(cgroupData), containerID) {
			continue
		}

		pidNS, err := readNSInode(filepath.Join(c.procRoot, pid, "ns", "pid"))
		if err != nil {
			continue
		}
		mntNS, err := readNSInode(filepath.Join(c.procRoot, pid, "ns", "mnt"))
		if err != nil {
			continue
		}

		return uint32(pidNS), uint32(mntNS), nil
	}

	return 0, 0, fmt.Errorf("container %s not found in /proc", containerID)
}

func readNSInode(path string) (uint64, error) {
	var stat syscall.Stat_t
	if err := syscall.Stat(path, &stat); err != nil {
		return 0, err
	}
	return stat.Ino, nil
}

func isNumeric(s string) bool {
	for _, c := range s {
		if c < '0' || c > '9' {
			return false
		}
	}
	return len(s) > 0
}

func (c *Client) Clientset() *kubernetes.Clientset { return c.clientset }
func (c *Client) Config() *rest.Config             { return c.config }
