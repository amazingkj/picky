package security

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/jiin/picky/internal/alert"
)

// DockerScanner monitors container health via the Docker Engine API.
type DockerScanner struct {
	socketPath string
	client     *http.Client
}

type containerInfo struct {
	ID    string `json:"Id"`
	Names []string
	State string
	Status string
}

// ContainerInfo is the public container info returned by ListContainers.
type ContainerInfo struct {
	Name   string `json:"name"`
	State  string `json:"state"`
	Status string `json:"status"`
}

func NewDockerScanner(socketPath string) *DockerScanner {
	if socketPath == "" {
		socketPath = "/var/run/docker.sock"
	}

	transport := &http.Transport{
		DialContext: func(_ context.Context, _, _ string) (net.Conn, error) {
			return net.DialTimeout("unix", socketPath, 5*time.Second)
		},
	}

	return &DockerScanner{
		socketPath: socketPath,
		client: &http.Client{
			Transport: transport,
			Timeout:   10 * time.Second,
		},
	}
}

func (d *DockerScanner) Name() string {
	return "docker"
}

func (d *DockerScanner) Interval() time.Duration {
	return 30 * time.Second
}

func (d *DockerScanner) Scan(ctx context.Context) ([]Finding, error) {
	now := time.Now()

	containers, err := d.listContainers(ctx)
	if err != nil {
		return nil, fmt.Errorf("list containers: %w", err)
	}

	var findings []Finding
	for _, c := range containers {
		name := containerName(c)

		// Skip the picky container itself.
		if name == "picky" {
			continue
		}

		switch c.State {
		case "exited", "dead":
			findings = append(findings, Finding{
				Scanner:   "docker_container",
				Message:   fmt.Sprintf("container %s is %s (%s)", name, c.State, c.Status),
				Severity:  alert.WARNING,
				Timestamp: now,
			})
		}

		if c.State == "running" && strings.Contains(c.Status, "unhealthy") {
			findings = append(findings, Finding{
				Scanner:   "docker_container",
				Message:   fmt.Sprintf("container %s is unhealthy (%s)", name, c.Status),
				Severity:  alert.WARNING,
				Timestamp: now,
			})
		}
	}

	return findings, nil
}

func (d *DockerScanner) listContainers(ctx context.Context) ([]containerInfo, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", "http://docker/containers/json?all=true", nil)
	if err != nil {
		return nil, err
	}

	resp, err := d.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("docker api returned %d", resp.StatusCode)
	}

	var containers []containerInfo
	if err := json.NewDecoder(resp.Body).Decode(&containers); err != nil {
		return nil, err
	}

	return containers, nil
}

// ListContainers returns a snapshot of all Docker containers.
func (d *DockerScanner) ListContainers(ctx context.Context) ([]ContainerInfo, error) {
	containers, err := d.listContainers(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]ContainerInfo, 0, len(containers))
	for _, c := range containers {
		out = append(out, ContainerInfo{
			Name:   containerName(c),
			State:  c.State,
			Status: c.Status,
		})
	}
	return out, nil
}

func containerName(c containerInfo) string {
	if len(c.Names) > 0 {
		name := c.Names[0]
		if len(name) > 1 && name[0] == '/' {
			return name[1:]
		}
		return name
	}
	if len(c.ID) > 12 {
		return c.ID[:12]
	}
	return c.ID
}

