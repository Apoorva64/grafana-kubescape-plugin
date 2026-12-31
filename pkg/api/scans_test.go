package api

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"

	"github.com/myorg/backend/pkg/api/dto"
)

func TestScansRoute(t *testing.T) {
	f := newAPIFixture(t)
	f.h.SetScanStatusProvider(func(context.Context) (*dto.ScanStatus, error) {
		reason := "BackoffLimitExceeded"
		status := "failed"
		return &dto.ScanStatus{
			GeneratedAt: "2026-12-22T12:00:00Z",
			Namespace:   "kubescape",
			CronJobs: []dto.ScanCronJob{{
				Name: "kubevuln-scheduler", Namespace: "kubescape", ScanType: "vulnerability",
				Schedule: "3 0 * * *", LatestJobName: strPtr("kubevuln-scheduler-1"), LatestJobStatus: &status,
				LatestJobReason: &reason,
			}},
			Jobs: []dto.ScanJob{{
				Name: "kubevuln-scheduler-1", Namespace: "kubescape", CronJobName: strPtr("kubevuln-scheduler"),
				ScanType: "vulnerability", Status: "failed", Reason: &reason, Failed: 4,
			}},
		}, nil
	})

	f.ident = f.viewer
	if rec := f.do(t, http.MethodGet, "/v1/scans", ""); rec.Code != http.StatusForbidden {
		t.Fatalf("viewer status = %d", rec.Code)
	}

	f.ident = f.admin
	rec := f.do(t, http.MethodGet, "/v1/scans", "")
	if rec.Code != http.StatusOK {
		t.Fatalf("admin status = %d body=%s", rec.Code, rec.Body.String())
	}
	var body dto.ScanStatus
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.CronJobs) != 1 || body.CronJobs[0].LatestJobStatus == nil || *body.CronJobs[0].LatestJobStatus != "failed" {
		t.Fatalf("cronjobs = %+v", body.CronJobs)
	}
	if len(body.Jobs) != 1 || body.Jobs[0].Status != "failed" || body.Jobs[0].Failed != 4 {
		t.Fatalf("jobs = %+v", body.Jobs)
	}
}

func strPtr(v string) *string { return &v }
