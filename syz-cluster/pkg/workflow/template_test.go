// Copyright 2026 syzkaller project authors. All rights reserved.
// Use of this source code is governed by Apache 2 LICENSE that can be found in the LICENSE file.

package workflow

import (
	"encoding/json"
	"testing"

	wfv1 "github.com/argoproj/argo-workflows/v3/pkg/apis/workflow/v1alpha1"
	"github.com/argoproj/argo-workflows/v3/util/template"
	"github.com/google/syzkaller/syz-cluster/pkg/api"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"sigs.k8s.io/yaml"
)

func TestWorkflowTemplateFuzzExpressions(t *testing.T) {
	wf := loadWorkflowForTest(t)
	processTargetTmpl := findTemplateByName(t, wf, "process-target")
	fuzzCampaignTmpl := findTemplateByName(t, wf, "fuzz-campaign")
	runFuzzTmplStep := findStepByName(t, processTargetTmpl, "run-fuzz")
	fuzzTmplStep := findStepByName(t, fuzzCampaignTmpl, "fuzz")

	evalProcessTargetWhen := func(t *testing.T, target api.TestTarget) (string, map[string]any) {
		t.Helper()
		elemJSON, err := json.Marshal(target)
		require.NoError(t, err)

		mergedParams := map[string]any{
			"inputs.parameters.element":                     string(elemJSON),
			"steps.patched-build.outputs.parameters.result": `{"build_id":"p1","success":true}`,
			"steps.base-build.outputs.parameters.result":    `{"build_id":"b1","success":true}`,
		}
		whenBytes, err := json.Marshal(runFuzzTmplStep.When)
		require.NoError(t, err)
		resolvedWhenJSON, err := template.ReplaceStrictAny(string(whenBytes), mergedParams, []string{"steps", "tasks"})
		require.NoError(t, err)
		var resolvedWhen string
		require.NoError(t, json.Unmarshal([]byte(resolvedWhenJSON), &resolvedWhen))
		return resolvedWhen, mergedParams
	}

	t.Run("nil-fuzz-skips-run-fuzz", func(t *testing.T) {
		when, _ := evalProcessTargetWhen(t, api.TestTarget{
			Track:  "KASAN",
			Fuzz:   nil,
			Retest: &api.RetestTask{Findings: []string{"f1"}},
		})
		assert.Equal(t, "false", when)
	})

	t.Run("empty-fuzz-slice-skips-run-fuzz", func(t *testing.T) {
		when, _ := evalProcessTargetWhen(t, api.TestTarget{
			Track:  "KASAN",
			Fuzz:   []*api.FuzzConfig{},
			Retest: &api.RetestTask{Findings: []string{"f1"}},
		})
		assert.Equal(t, "false", when)
	})

	t.Run("multiple-fuzz-configs-expand-and-format-test-name", func(t *testing.T) {
		when, mergedParams := evalProcessTargetWhen(t, api.TestTarget{
			Track: "KASAN",
			Fuzz: []*api.FuzzConfig{
				{Label: "Fuzz (kvm)", Focus: []string{"kvm"}},
				{Label: "Fuzz (net)", Focus: []string{"net"}},
				{},
			},
		})
		assert.Equal(t, "true", when)

		stepBytes, err := json.Marshal(runFuzzTmplStep)
		require.NoError(t, err)
		resolvedStepJSON, err := template.ReplaceStrictAny(string(stepBytes), mergedParams, []string{"steps", "tasks"})
		require.NoError(t, err)

		var resolvedStep wfv1.WorkflowStep
		require.NoError(t, json.Unmarshal([]byte(resolvedStepJSON), &resolvedStep))

		var items []wfv1.Item
		require.NoError(t, json.Unmarshal([]byte(resolvedStep.WithParam), &items))
		require.Len(t, items, 3)

		fuzzStepBytes, err := json.Marshal(fuzzTmplStep)
		require.NoError(t, err)

		wantNames := []string{"[KASAN] Fuzz (kvm)", "[KASAN] Fuzz (net)", "[KASAN] Fuzz"}
		for i, item := range items {
			cfgJSON, err := json.Marshal(item.GetMapVal())
			require.NoError(t, err)

			campaignParams := map[string]any{
				"inputs.parameters.config":                          string(cfgJSON),
				"inputs.parameters.track":                           "KASAN",
				"inputs.parameters.base-build-id":                   "b1",
				"inputs.parameters.patched-build-id":                "p1",
				"steps.save-fuzz-config.outputs.artifacts.artifact": "art",
			}
			resolvedFuzzJSON, err := template.ReplaceStrictAny(string(fuzzStepBytes), campaignParams, []string{"steps", "tasks"})
			require.NoError(t, err)

			var resolvedFuzzStep wfv1.WorkflowStep
			require.NoError(t, json.Unmarshal([]byte(resolvedFuzzJSON), &resolvedFuzzStep))
			testNameParam := resolvedFuzzStep.Arguments.GetParameterByName("test-name")
			require.NotNil(t, testNameParam)
			require.NotNil(t, testNameParam.Value)
			assert.Equal(t, wantNames[i], testNameParam.Value.String())
		}
	})
}

func loadWorkflowForTest(t *testing.T) *wfv1.Workflow {
	t.Helper()
	data, err := workflowsFS.ReadFile("template.yaml")
	require.NoError(t, err)
	var wf wfv1.Workflow
	require.NoError(t, yaml.Unmarshal(data, &wf))
	return &wf
}

func findTemplateByName(t *testing.T, wf *wfv1.Workflow, name string) *wfv1.Template {
	t.Helper()
	for i := range wf.Spec.Templates {
		if wf.Spec.Templates[i].Name == name {
			return &wf.Spec.Templates[i]
		}
	}
	t.Fatalf("template %q not found", name)
	return nil
}

func findStepByName(t *testing.T, tmpl *wfv1.Template, stepName string) *wfv1.WorkflowStep {
	t.Helper()
	for i := range tmpl.Steps {
		for j := range tmpl.Steps[i].Steps {
			if tmpl.Steps[i].Steps[j].Name == stepName {
				return &tmpl.Steps[i].Steps[j]
			}
		}
	}
	t.Fatalf("step %q not found in template %q", stepName, tmpl.Name)
	return nil
}
