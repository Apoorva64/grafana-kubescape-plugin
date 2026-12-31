package kubescape

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"go.opentelemetry.io/otel/attribute"

	"github.com/myorg/backend/pkg/telemetry"
)

// ScanCondition is a bounded batch/v1 Job condition.
type ScanCondition struct {
	Type               string
	Status             string
	Reason             string
	Message            string
	LastTransitionTime *metav1.Time
}

// ScanCronJob is a bounded read-only view of a batch/v1 CronJob in the
// configured Kubescape namespace.
type ScanCronJob struct {
	Name               string
	Namespace          string
	Schedule           string
	TimeZone           string
	Suspend            bool
	Active             int
	LastScheduleTime   *metav1.Time
	LastSuccessfulTime *metav1.Time
}

// ScanJob is a bounded read-only view of a batch/v1 Job in the configured
// Kubescape namespace.
type ScanJob struct {
	Name           string
	Namespace      string
	CronJobName    string
	AppLabel       string
	CreatedAt      *metav1.Time
	StartTime      *metav1.Time
	CompletionTime *metav1.Time
	Active         int
	Succeeded      int
	Failed         int
	Conditions     []ScanCondition
}

// ScanStatus contains the batch/v1 scan CronJobs and Jobs visible in the
// configured Kubescape namespace.
type ScanStatus struct {
	Namespace string
	CronJobs  []ScanCronJob
	Jobs      []ScanJob
}

type cronJobListPayload struct {
	Kind  string `json:"kind"`
	Items []struct {
		Metadata struct {
			Name              string       `json:"name"`
			Namespace         string       `json:"namespace"`
			CreationTimestamp *metav1.Time `json:"creationTimestamp"`
		} `json:"metadata"`
		Spec struct {
			Schedule string  `json:"schedule"`
			Suspend  *bool   `json:"suspend"`
			TimeZone *string `json:"timeZone"`
		} `json:"spec"`
		Status struct {
			Active []struct {
				Name string `json:"name"`
			} `json:"active"`
			LastScheduleTime   *metav1.Time `json:"lastScheduleTime"`
			LastSuccessfulTime *metav1.Time `json:"lastSuccessfulTime"`
		} `json:"status"`
	} `json:"items"`
}

type jobListPayload struct {
	Kind  string `json:"kind"`
	Items []struct {
		Metadata struct {
			Name              string            `json:"name"`
			Namespace         string            `json:"namespace"`
			CreationTimestamp *metav1.Time      `json:"creationTimestamp"`
			Labels            map[string]string `json:"labels"`
			OwnerReferences   []struct {
				Kind       string `json:"kind"`
				Name       string `json:"name"`
				Controller *bool  `json:"controller"`
			} `json:"ownerReferences"`
		} `json:"metadata"`
		Status struct {
			Active         int          `json:"active"`
			Succeeded      int          `json:"succeeded"`
			Failed         int          `json:"failed"`
			StartTime      *metav1.Time `json:"startTime"`
			CompletionTime *metav1.Time `json:"completionTime"`
			Conditions     []struct {
				Type               string       `json:"type"`
				Status             string       `json:"status"`
				Reason             string       `json:"reason"`
				Message            string       `json:"message"`
				LastTransitionTime *metav1.Time `json:"lastTransitionTime"`
			} `json:"conditions"`
		} `json:"status"`
	} `json:"items"`
}

func (c *Client) listScanCollection(ctx context.Context, namespace, resource, kind, purpose string, limit int, out any) (err error) {
	ctx, span := telemetry.StartSpan(ctx, "kubescape.scan.list",
		attribute.String("kubescape.source", resource),
		attribute.String("kubescape.purpose", purpose),
	)
	defer func() {
		telemetry.EndSpan(span, traceErrorCode(err))
	}()
	if limit <= 0 {
		limit = 200
	}
	query := url.Values{}
	query.Set("limit", fmt.Sprintf("%d", limit))
	path := fmt.Sprintf("/apis/batch/v1/namespaces/%s/%s", url.PathEscape(namespace), resource)
	resp, lr, cancel, err := c.request(ctx, http.MethodGet, path, query, c.timeout(c.limits.ListTimeoutSeconds), c.limits.MaxListPageBytes, resource, purpose)
	if err != nil {
		return err
	}
	defer cancel()
	defer lr.release()
	defer func() { _ = resp.Body.Close() }()
	defer func() { telemetry.AddDecodedBytes(resource, "list", lr.used) }()
	if err := json.NewDecoder(lr).Decode(out); err != nil {
		return decodeError(err)
	}
	var listKind string
	switch payload := out.(type) {
	case *cronJobListPayload:
		listKind = payload.Kind
	case *jobListPayload:
		listKind = payload.Kind
	}
	if listKind != "" && listKind != kind+"List" {
		return malformed("unexpected list kind")
	}
	return nil
}

// ListScanStatus reads bounded scan CronJobs and Jobs from the configured
// Kubescape namespace. It never reads pods, logs or secrets.
func (c *Client) ListScanStatus(ctx context.Context, namespace string) (out *ScanStatus, err error) {
	if namespace == "" {
		return nil, &APIError{Kind: ErrKindInvalidConfig, Code: "namespace_missing"}
	}
	var cronJobs cronJobListPayload
	if err := c.listScanCollection(ctx, namespace, "cronjobs", "CronJob", "scan-cronjobs", 200, &cronJobs); err != nil {
		return nil, err
	}
	var jobs jobListPayload
	if err := c.listScanCollection(ctx, namespace, "jobs", "Job", "scan-jobs", 500, &jobs); err != nil {
		return nil, err
	}
	out = &ScanStatus{
		Namespace: namespace,
		CronJobs:  make([]ScanCronJob, 0, len(cronJobs.Items)),
		Jobs:      make([]ScanJob, 0, len(jobs.Items)),
	}
	for _, item := range cronJobs.Items {
		if item.Metadata.Name == "" {
			continue
		}
		suspend := false
		if item.Spec.Suspend != nil {
			suspend = *item.Spec.Suspend
		}
		timeZone := ""
		if item.Spec.TimeZone != nil {
			timeZone = *item.Spec.TimeZone
		}
		out.CronJobs = append(out.CronJobs, ScanCronJob{
			Name:               item.Metadata.Name,
			Namespace:          item.Metadata.Namespace,
			Schedule:           item.Spec.Schedule,
			TimeZone:           timeZone,
			Suspend:            suspend,
			Active:             len(item.Status.Active),
			LastScheduleTime:   item.Status.LastScheduleTime,
			LastSuccessfulTime: item.Status.LastSuccessfulTime,
		})
	}
	for _, item := range jobs.Items {
		if item.Metadata.Name == "" {
			continue
		}
		job := ScanJob{
			Name:           item.Metadata.Name,
			Namespace:      item.Metadata.Namespace,
			AppLabel:       item.Metadata.Labels["app"],
			CreatedAt:      item.Metadata.CreationTimestamp,
			StartTime:      item.Status.StartTime,
			CompletionTime: item.Status.CompletionTime,
			Active:         item.Status.Active,
			Succeeded:      item.Status.Succeeded,
			Failed:         item.Status.Failed,
			Conditions:     make([]ScanCondition, 0, len(item.Status.Conditions)),
		}
		for _, owner := range item.Metadata.OwnerReferences {
			if owner.Kind == "CronJob" && owner.Name != "" && (owner.Controller == nil || *owner.Controller) {
				job.CronJobName = owner.Name
				break
			}
		}
		for _, cond := range item.Status.Conditions {
			job.Conditions = append(job.Conditions, ScanCondition{
				Type:               cond.Type,
				Status:             cond.Status,
				Reason:             cond.Reason,
				Message:            cond.Message,
				LastTransitionTime: cond.LastTransitionTime,
			})
		}
		out.Jobs = append(out.Jobs, job)
	}
	return out, nil
}
