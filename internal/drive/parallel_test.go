package drive_test

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/carteiro-app/carteiro/internal/drive"
	"github.com/carteiro-app/carteiro/internal/drive/drivetest"
)

// rateLimiter devolve 403 com o motivo dado nas primeiras n requisições.
type rateLimiter struct {
	base   http.RoundTripper
	reason string
	left   atomic.Int64
	seen   atomic.Int64
}

func (r *rateLimiter) RoundTrip(req *http.Request) (*http.Response, error) {
	if r.left.Add(-1) >= 0 {
		r.seen.Add(1)
		if req.Body != nil {
			_, _ = io.Copy(io.Discard, req.Body)
			_ = req.Body.Close()
		}
		body := fmt.Sprintf(`{"error":{"code":403,"errors":[{"domain":"usageLimits","reason":%q}],"message":"x"}}`, r.reason)
		return &http.Response{StatusCode: http.StatusForbidden, Header: http.Header{}, Request: req,
			Body: io.NopCloser(strings.NewReader(body))}, nil
	}
	return r.base.RoundTrip(req)
}

func TestRateLimit403IsRetriedButQuotaIsNot(t *testing.T) {
	for _, tc := range []struct {
		reason string
		ok     bool
	}{{"userRateLimitExceeded", true}, {"rateLimitExceeded", true}, {"storageQuotaExceeded", false}, {"insufficientFilePermissions", false}} {
		srv := drivetest.New(t)
		rl := &rateLimiter{base: srv.Client().Transport, reason: tc.reason}
		rl.left.Store(3)
		c := drive.NewClient(&http.Client{Transport: rl}, drive.Options{BaseURL: srv.BaseURL(), UploadURL: srv.UploadURL(),
			BaseBackoff: time.Millisecond, MaxBackoff: 2 * time.Millisecond})
		tgt := drive.NewTarget(c, "Carteiro")
		err := tgt.Put(context.Background(), "a/objects/00/x.age", bytes.NewReader([]byte("oi")), 2)
		if tc.ok != (err == nil) {
			t.Errorf("%s: err=%v", tc.reason, err)
		}
		if !tc.ok && (rl.seen.Load() != 1 || !strings.Contains(err.Error(), tc.reason)) {
			t.Errorf("%s: não deveria repetir e o motivo deveria aparecer: tentativas=%d err=%v", tc.reason, rl.seen.Load(), err)
		}
	}
}

// TestParallelPutsDoNotDuplicate: muitos envios simultâneos em pastas novas não
// criam pastas nem arquivos repetidos no Drive.
func TestParallelPutsDoNotDuplicate(t *testing.T) {
	srv := drivetest.New(t)
	c := drive.NewClient(srv.Client(), drive.Options{BaseURL: srv.BaseURL(), UploadURL: srv.UploadURL(), Parallel: 8})
	tgt := drive.NewTarget(c, "Carteiro")
	var wg sync.WaitGroup
	for w := 0; w < 8; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				key := fmt.Sprintf("conta/objects/%02x/w%d-%d.age", i%4, w, i)
				if err := tgt.Put(context.Background(), key, strings.NewReader(key), int64(len(key))); err != nil {
					t.Error(err)
				}
			}
		}()
	}
	wg.Wait()
	seen := map[string]int{}
	folders := 0
	for _, f := range srv.AllFiles() {
		seen[strings.Join(f.Parents, ",")+"/"+f.Name]++
		if f.MimeType == drive.FolderMIME {
			folders++
		}
	}
	for k, n := range seen {
		if n != 1 {
			t.Errorf("%s repetido %d vezes", k, n)
		}
	}
	if folders != 7 || len(seen) != 7+160 { // Carteiro, conta, objects e 4 subpastas
		t.Errorf("pastas=%d itens=%d", folders, len(seen))
	}
}

func TestParallelOptionBounds(t *testing.T) {
	for in, want := range map[int]int{0: drive.DefaultParallel, -1: drive.DefaultParallel, 1: 1, 5: 5, 50: drive.MaxParallel} {
		tgt := drive.NewTarget(drive.NewClient(http.DefaultClient, drive.Options{Parallel: in}), "x")
		if got := tgt.(interface{ Parallelism() int }).Parallelism(); got != want {
			t.Errorf("Parallel=%d -> %d, quer %d", in, got, want)
		}
	}
}
