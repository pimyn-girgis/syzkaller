// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package workflow

import (
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/argoproj/argo-workflows/v3/pkg/apis/workflow/v1alpha1"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

// Triage must not take a processing slot: only the template that builds and fuzzes a target
// is allowed to hold the semaphore. Argo fails the workflow if the referenced ConfigMap key
// does not exist, so every overlay must define it.
func TestTargetSemaphore(t *testing.T) {
	data, err := workflowsFS.ReadFile("template.yaml")
	require.NoError(t, err)
	var wf v1alpha1.Workflow
	require.NoError(t, yaml.UnmarshalStrict(data, &wf))

	require.Nil(t, wf.Spec.Synchronization)
	var ref *v1alpha1.SemaphoreRef
	for _, tmpl := range wf.Spec.Templates {
		if tmpl.Name != "process-target" {
			assert.Nil(t, tmpl.Synchronization, "template %q", tmpl.Name)
			continue
		}
		require.NotNil(t, tmpl.Synchronization)
		require.Len(t, tmpl.Synchronization.Semaphores, 1)
		ref = tmpl.Synchronization.Semaphores[0]
	}
	require.NotNil(t, ref, "process-target template is not found")
	require.NotNil(t, ref.ConfigMapKeyRef)

	// We are in syz-cluster/pkg/workflow.
	overlaysDir := filepath.Join("..", "..", "overlays")
	configured := 0
	err = filepath.WalkDir(overlaysDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || d.Name() != "kustomization.yaml" {
			return err
		}
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		var kustomization struct {
			ConfigMapGenerator []struct {
				Name     string   `json:"name"`
				Literals []string `json:"literals"`
			} `json:"configMapGenerator"`
		}
		require.NoError(t, yaml.Unmarshal(data, &kustomization), path)
		for _, generator := range kustomization.ConfigMapGenerator {
			if generator.Name != ref.ConfigMapKeyRef.Name {
				continue
			}
			configured++
			limit := 0
			for _, literal := range generator.Literals {
				if value, ok := strings.CutPrefix(literal, ref.ConfigMapKeyRef.Key+"="); ok {
					limit, err = strconv.Atoi(value)
					assert.NoError(t, err, path)
				}
			}
			assert.Positive(t, limit, "%s must set %s", path, ref.ConfigMapKeyRef.Key)
		}
		return nil
	})
	require.NoError(t, err)
	assert.Positive(t, configured, "no overlay generates the %q ConfigMap", ref.ConfigMapKeyRef.Name)
}
