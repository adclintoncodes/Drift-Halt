package sink

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"sync"
	"time"
)

// AlertType classifies a security finding.
type AlertType string

const (
	AlertRuntimeDrift       AlertType = "RUNTIME_DRIFT"
	AlertSuspiciousLineage  AlertType = "SUSPICIOUS_LINEAGE"
)

// Alert is a structured NDJSON / webhook payload.
type Alert struct {
	Type          AlertType `json:"type"`
	Timestamp     time.Time `json:"timestamp"`
	PID           uint32    `json:"pid"`
	PPID          uint32    `json:"ppid"`
	UID           uint32    `json:"uid"`
	Comm          string    `json:"comm"`
	Filename      string    `json:"filename"`
	ContainerID   string    `json:"container_id"`
	ContainerName string    `json:"container_name"`
	Image         string    `json:"image,omitempty"`
	CgroupID      uint64    `json:"cgroup_id"`
	Chain         string    `json:"chain,omitempty"`
	Reason        string    `json:"reason"`
	Enforced      bool      `json:"enforced"`
}

// Sink emits alerts to stdout and/or an HTTP webhook.
type Sink struct {
	webhookURL string
	quiet      bool
	client     *http.Client
	wg         sync.WaitGroup
}

// New creates an alert sink.
func New(webhookURL string, quiet bool) *Sink {
	return &Sink{
		webhookURL: webhookURL,
		quiet:      quiet,
		client: &http.Client{
			Timeout: 5 * time.Second,
		},
	}
}

// Emit writes NDJSON to stdout (unless quiet) and optionally posts to a webhook.
func (s *Sink) Emit(alert Alert) error {
	if alert.Timestamp.IsZero() {
		alert.Timestamp = time.Now().UTC()
	}
	raw, err := json.Marshal(alert)
	if err != nil {
		return err
	}
	if !s.quiet {
		if _, err := fmt.Fprintln(os.Stdout, string(raw)); err != nil {
			return err
		}
	}
	if s.webhookURL == "" {
		return nil
	}

	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		_ = s.postWebhook(raw)
	}()
	return nil
}

func (s *Sink) postWebhook(raw []byte) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.webhookURL, bytes.NewReader(raw))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook status %d", resp.StatusCode)
	}
	return nil
}

// Close waits for in-flight webhook deliveries.
func (s *Sink) Close() {
	s.wg.Wait()
}
