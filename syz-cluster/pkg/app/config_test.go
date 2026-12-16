// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package app

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestConfigs(t *testing.T) {
	wd, err := os.Getwd()
	if err != nil {
		t.Fatalf("failed to get wd: %v", err)
	}
	// We are in syz-cluster/pkg/app.
	// We want to find syz-cluster/overlays.
	overlaysDir := filepath.Join(wd, "..", "..", "overlays")

	err = filepath.Walk(overlaysDir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() {
			return nil
		}
		if !strings.HasSuffix(path, "global-config.yaml") {
			return nil
		}

		t.Run(path, func(t *testing.T) {
			_, err := loadConfig(path)
			require.NoError(t, err)
		})
		return nil
	})

	if err != nil {
		t.Fatalf("filepath.Walk failed: %v", err)
	}
}

func TestOwnEmails(t *testing.T) {
	var nilCfg *EmailConfig
	require.Nil(t, nilCfg.OwnEmails())

	cfg := &EmailConfig{
		Dashapi: &DashapiConfig{
			From: "bot@dashapi.com",
		},
		SMTP: &SMTPConfig{
			From: "bot@smtp.com",
		},
		ExtraOwnEmails: []string{
			"bot@kernel.org",
			"bot@dashapi.com",
		},
	}

	got := cfg.OwnEmails()
	want := []string{"bot@dashapi.com", "bot@kernel.org", "bot@smtp.com"}
	require.Equal(t, want, got)
}

func TestRegionSettings(t *testing.T) {
	cfg := &AppConfig{
		ParallelWorkflows: 3,
		Regions: map[string]*RegionConfig{
			"region-a": {ParallelWorkflows: 20},
			"region-b": {ParallelWorkflows: 0},
		},
	}
	tests := []struct {
		name    string
		region  string
		want    int
		wantErr string
	}{
		{name: "no region uses top-level settings", region: "", want: 3},
		{name: "listed region", region: "region-a", want: 20},
		{name: "listed region with no workflows", region: "region-b", want: 0},
		{name: "unknown region", region: "region-c", wantErr: `region "region-c" is not listed in regions`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			got, err := cfg.RegionSettings(test.region)
			if test.wantErr != "" {
				require.EqualError(t, err, test.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.want, got.ParallelWorkflows)
		})
	}
}

func TestLoadRegions(t *testing.T) {
	tests := []struct {
		name    string
		config  string
		want    map[string]*RegionConfig
		wantErr string
	}{
		{
			name: "no regions",
			config: `
URL: http://localhost
`,
		},
		{
			name: "two regions",
			config: `
URL: http://localhost
regions:
  region-a:
    parallelWorkflows: 20
  region-b:
    parallelWorkflows: 10
`,
			want: map[string]*RegionConfig{
				"region-a": {ParallelWorkflows: 20},
				"region-b": {ParallelWorkflows: 10},
			},
		},
		{
			name: "region without settings",
			config: `
URL: http://localhost
regions:
  region-a:
`,
			wantErr: `regions: "region-a" has no settings`,
		},
		{
			name: "empty region name",
			config: `
URL: http://localhost
regions:
  "":
    parallelWorkflows: 1
`,
			wantErr: `regions: the region name must not be empty`,
		},
		{
			name: "negative parallelism",
			config: `
URL: http://localhost
regions:
  region-a:
    parallelWorkflows: -1
`,
			wantErr: `regions: "region-a": parallelWorkflows must be non-negative`,
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.yaml")
			require.NoError(t, os.WriteFile(path, []byte(test.config), 0600))
			cfg, err := loadConfig(path)
			if test.wantErr != "" {
				require.EqualError(t, err, test.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, test.want, cfg.Regions)
		})
	}
}
