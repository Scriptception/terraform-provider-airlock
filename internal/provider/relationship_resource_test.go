package provider

import (
	"context"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestRelationshipResourcesReadOnlySchemaAttributes(t *testing.T) {
	ctx := context.Background()
	tests := []struct {
		name  string
		res   *relResource
		attrs map[string]any
		want  relModel
	}{
		{
			name:  "application policy",
			res:   NewGroupApplicationPolicyResource().(*relResource),
			attrs: map[string]any{"id": "g:a", "group_id": "g", "target_id": "a"},
			want:  relModel{ID: types.StringValue("g:a"), GroupID: types.StringValue("g"), TargetID: types.StringValue("a")},
		},
		{
			name:  "baseline policy",
			res:   NewGroupBaselinePolicyResource().(*relResource),
			attrs: map[string]any{"id": "g:base", "group_id": "g", "target_id": "base"},
			want:  relModel{ID: types.StringValue("g:base"), GroupID: types.StringValue("g"), TargetID: types.StringValue("base")},
		},
		{
			name:  "blocklist policy",
			res:   NewGroupBlocklistPolicyResource().(*relResource),
			attrs: map[string]any{"id": "g:b", "group_id": "g", "target_id": "b", "audit": true},
			want:  relModel{ID: types.StringValue("g:b"), GroupID: types.StringValue("g"), TargetID: types.StringValue("b"), Audit: types.BoolValue(true)},
		},
		{
			name:  "planned blocklist with unknown audit",
			res:   NewGroupBlocklistPolicyResource().(*relResource),
			attrs: map[string]any{"id": types.StringUnknown(), "group_id": "g", "target_id": "b", "audit": types.BoolUnknown()},
			want:  relModel{ID: types.StringUnknown(), GroupID: types.StringValue("g"), TargetID: types.StringValue("b"), Audit: types.BoolUnknown()},
		},
		{
			name:  "path",
			res:   NewGroupPathResource().(*relResource),
			attrs: map[string]any{"id": "g:C:\\Tools\\*", "group_id": "g", "value": "C:\\Tools\\*", "comment": "trusted"},
			want:  relModel{ID: types.StringValue("g:C:\\Tools\\*"), GroupID: types.StringValue("g"), Value: types.StringValue("C:\\Tools\\*"), Comment: types.StringValue("trusted")},
		},
		{
			name:  "path with null comment",
			res:   NewGroupPathResource().(*relResource),
			attrs: map[string]any{"id": "g:path", "group_id": "g", "value": "path", "comment": types.StringNull()},
			want:  relModel{ID: types.StringValue("g:path"), GroupID: types.StringValue("g"), Value: types.StringValue("path"), Comment: types.StringNull()},
		},
		{
			name:  "process",
			res:   NewGroupProcessResource().(*relResource),
			attrs: map[string]any{"id": "g:pprocess:tool.exe", "group_id": "g", "type": "pprocess", "value": "tool.exe", "comment": "trusted"},
			want:  relModel{ID: types.StringValue("g:pprocess:tool.exe"), GroupID: types.StringValue("g"), Type: types.StringValue("pprocess"), Value: types.StringValue("tool.exe"), Comment: types.StringValue("trusted")},
		},
		{
			name:  "publisher",
			res:   NewGroupPublisherResource().(*relResource),
			attrs: map[string]any{"id": "g:Publisher", "group_id": "g", "value": "Publisher", "comment": "trusted"},
			want:  relModel{ID: types.StringValue("g:Publisher"), GroupID: types.StringValue("g"), Value: types.StringValue("Publisher"), Comment: types.StringValue("trusted")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			schema := schemaForResourceTest(t, tt.res)
			if len(schema.Attributes) != len(tt.attrs) {
				t.Fatalf("schema has %d attributes, want %d", len(schema.Attributes), len(tt.attrs))
			}
			empty := tftypes.NewValue(schema.Type().TerraformType(ctx), nil)
			plan := tfsdk.Plan{Schema: schema, Raw: empty}
			for name, value := range tt.attrs {
				if diags := plan.SetAttribute(ctx, pathRoot(name), value); diags.HasError() {
					t.Fatalf("set plan attribute %q: %v", name, diags)
				}
			}

			var got relModel
			diags := tt.res.mapAttributes(ctx, &got, plan.GetAttribute)
			if diags.HasError() || got != tt.want {
				t.Fatalf("read plan: got %#v, want %#v, diagnostics: %v", got, tt.want, diags)
			}

			state := tfsdk.State{Schema: schema, Raw: empty}
			if diags := tt.res.mapAttributes(ctx, &tt.want, state.SetAttribute); diags.HasError() {
				t.Fatalf("write state: %v", diags)
			}
			if !state.Raw.Equal(plan.Raw) {
				t.Fatalf("state: got %s, want %s", state.Raw, plan.Raw)
			}
		})
	}
}

func TestRelationshipStateWriterUpdatesResponseState(t *testing.T) {
	ctx := context.Background()
	resourceImpl := NewGroupBlocklistPolicyResource().(*relResource)
	type blocklistRelationshipState struct {
		ID       types.String `tfsdk:"id"`
		GroupID  types.String `tfsdk:"group_id"`
		TargetID types.String `tfsdk:"target_id"`
		Audit    types.Bool   `tfsdk:"audit"`
	}
	state := tfsdk.State{Schema: schemaForResourceTest(t, resourceImpl)}
	if diags := state.Set(ctx, &blocklistRelationshipState{
		ID: types.StringUnknown(), GroupID: types.StringValue("group-1"),
		TargetID: types.StringValue("blocklist-1"), Audit: types.BoolUnknown(),
	}); diags.HasError() {
		t.Fatalf("initial state: %v", diags)
	}
	want := relModel{
		ID: types.StringValue("group-1:blocklist-1"), GroupID: types.StringValue("group-1"),
		TargetID: types.StringValue("blocklist-1"), Audit: types.BoolValue(true),
	}
	if diags := resourceImpl.mapAttributes(ctx, &want, state.SetAttribute); diags.HasError() {
		t.Fatalf("set relationship state: %v", diags)
	}
	var got blocklistRelationshipState
	if diags := state.Get(ctx, &got); diags.HasError() {
		t.Fatalf("read relationship state: %v", diags)
	}
	if got.ID.ValueString() != want.ID.ValueString() || !got.Audit.ValueBool() {
		t.Fatalf("state was not updated: %#v", got)
	}
}
