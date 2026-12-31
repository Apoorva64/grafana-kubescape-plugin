package kubescape

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/myorg/backend/pkg/policy"
)

func TestListScanStatus(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/apis/batch/v1/namespaces/kubescape/cronjobs":
			_, _ = w.Write([]byte(`{
				"kind":"CronJobList",
				"items":[{
					"metadata":{"name":"kubevuln-scheduler","namespace":"kubescape"},
					"spec":{"schedule":"3 0 * * *","suspend":false,"timeZone":"UTC"},
					"status":{"active":[{"name":"job-a"}],"lastScheduleTime":"2026-12-22T00:03:00Z","lastSuccessfulTime":"2026-12-22T00:04:10Z"}
				}]
			}`))
		case "/apis/batch/v1/namespaces/kubescape/jobs":
			_, _ = w.Write([]byte(`{
				"kind":"JobList",
				"items":[{
					"metadata":{
						"name":"kubevuln-scheduler-29001",
						"namespace":"kubescape",
						"creationTimestamp":"2026-12-22T00:03:00Z",
						"labels":{"app":"kubevuln-scheduler"},
						"ownerReferences":[{"kind":"CronJob","name":"kubevuln-scheduler","controller":true}]
					},
					"status":{
						"active":0,
						"succeeded":0,
						"failed":4,
						"startTime":"2026-12-22T00:03:01Z",
						"completionTime":"2026-12-22T00:04:10Z",
						"conditions":[{"type":"Failed","status":"True","reason":"BackoffLimitExceeded","message":"Job has reached the specified backoff limit"}]
					}
				}]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	limits := policy.DefaultLimitsConfig()
	limits.RequestsPerSecond = 100
	limits.Burst = 100
	client := NewClientWithHTTP(server.URL, server.Client(), limits)
	status, err := client.ListScanStatus(context.Background(), "kubescape")
	if err != nil {
		t.Fatal(err)
	}
	if len(status.CronJobs) != 1 || status.CronJobs[0].Name != "kubevuln-scheduler" || status.CronJobs[0].Active != 1 {
		t.Fatalf("cronjobs = %+v", status.CronJobs)
	}
	if len(status.Jobs) != 1 {
		t.Fatalf("jobs = %+v", status.Jobs)
	}
	job := status.Jobs[0]
	if job.CronJobName != "kubevuln-scheduler" || job.Failed != 4 || len(job.Conditions) != 1 || job.Conditions[0].Reason != "BackoffLimitExceeded" {
		t.Fatalf("job = %+v", job)
	}
}
