package provider

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/datasource"
	"github.com/hashicorp/terraform-plugin-framework/resource"
	"github.com/hashicorp/terraform-plugin-framework/tfsdk"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/Scriptception/terraform-provider-airlock/internal/client"
)

func mockAPI(t *testing.T, handler http.HandlerFunc) *client.Client {
	t.Helper()
	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)
	api, err := client.New(client.Config{URL: server.URL, APIKey: "test-key"})
	if err != nil {
		t.Fatal(err)
	}
	return api
}

func TestRepositoryHashReadDistinguishesAbsentFromUnknown(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name, result      string
		absent, wantError bool
	}{
		{"present", `{"sha256":"` + hashA + `","result":"Success","data":{"applications":null}}`, false, false},
		{"absent", `{"sha256":"` + hashA + `","result":"Fail (Not Found)"}`, true, false},
		{"query error", `{"sha256":"` + hashA + `","result":"Fail (Query Error)"}`, false, true},
		{"wrong identity", `{"sha256":"` + hashB + `","result":"Fail (Not Found)"}`, false, true},
		{"wrong count", "", false, true},
		{"no data", `{"sha256":"` + hashA + `","result":"Success"}`, false, true},
		{"unknown status", `{"sha256":"` + hashA + `","result":"Unknown"}`, false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewRepositoryHashResource().(*repositoryHashResource)
			r.client = mockAPI(t, func(w http.ResponseWriter, req *http.Request) {
				var body struct {
					Hashes []string `json:"hashes"`
				}
				if req.Method != "POST" || req.URL.Path != "/v1/hash/query" || json.NewDecoder(req.Body).Decode(&body) != nil || len(body.Hashes) != 1 || body.Hashes[0] != hashA {
					t.Error("unexpected hash query")
				}
				_, _ = io.WriteString(w, `{"error":"Success","response":{"results":[`+tc.result+`]}}`)
			})
			state := tfsdk.State{Schema: schemaForResourceTest(t, r)}
			model := repositoryHashModel{ID: types.StringValue(hashA), SHA256: types.StringValue(hashA), Path: types.StringValue("file"), QueryJSON: types.StringValue("[]")}
			if d := state.Set(ctx, &model); d.HasError() {
				t.Fatal(d)
			}
			resp := &resource.ReadResponse{State: state}
			r.Read(ctx, resource.ReadRequest{State: state}, resp)
			if resp.Diagnostics.HasError() != tc.wantError || resp.State.Raw.IsNull() != tc.absent {
				t.Fatalf("null=%t diagnostics=%v", resp.State.Raw.IsNull(), resp.Diagnostics)
			}
			if tc.absent {
				return
			}
			var after repositoryHashModel
			if d := resp.State.Get(ctx, &after); d.HasError() {
				t.Fatal(d)
			}
			if after.ID != model.ID || after.Path != model.Path {
				t.Fatal("lost prior identity or metadata")
			}
			if tc.wantError {
				if after.QueryJSON != model.QueryJSON {
					t.Error("query error overwrote state")
				}
			} else if !strings.Contains(after.QueryJSON.ValueString(), `"hash":"`+hashA+`"`) || !strings.Contains(after.QueryJSON.ValueString(), `"sha256":"`+hashA+`"`) {
				t.Errorf("missing hash in %s", after.QueryJSON)
			}
		})
	}
}

func TestApplicationCategoryRefreshAcrossVersions(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct{ name, field, want string }{
		{"older listing", "", "recorded"},
		{"new listing", `,"categoryid":"observed"`, "observed"},
		{"subcategory", `,"categoryid":"parent","subcategoryid":"child"`, "child"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := NewApplicationResource().(*simpleResource)
			r.client = mockAPI(t, func(w http.ResponseWriter, req *http.Request) {
				if req.Method != "POST" || req.URL.Path != "/v1/application" {
					t.Error("unexpected listing request")
				}
				_, _ = io.WriteString(w, `{"error":"Success","response":{"applications":[{"applicationid":"app","name":"Example","version":"1"`+tc.field+`}]}}`)
			})
			state := tfsdk.State{Schema: schemaForResourceTest(t, r)}
			state.Raw = tftypes.NewValue(state.Schema.Type().TerraformType(ctx), nil)
			for k, v := range map[string]string{"id": "app", "name": "Example", "version": "1", "category_id": "recorded"} {
				if d := state.SetAttribute(ctx, pathRoot(k), v); d.HasError() {
					t.Fatal(d)
				}
			}
			resp := &resource.ReadResponse{State: state}
			r.Read(ctx, resource.ReadRequest{State: state}, resp)
			if resp.Diagnostics.HasError() {
				t.Fatal(resp.Diagnostics)
			}
			var category types.String
			if d := resp.State.GetAttribute(ctx, pathRoot("category_id"), &category); d.HasError() {
				t.Fatal(d)
			}
			if category.ValueString() != tc.want {
				t.Errorf("category=%v", category)
			}
		})
	}
}

func TestGroupPolicyReadOptionsAndState(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		name     string
		flag     types.Bool
		response string
		wantErr  bool
	}{
		{"legacy", types.BoolNull(), `"groupid":"group"`, false},
		{"omitted identity", types.BoolNull(), `"settings":{}`, false},
		{"explicit false", types.BoolValue(false), `"groupid":"group"`, false},
		{"details", types.BoolValue(true), `"groupid":"group","agentic":{}`, false},
		{"details unavailable", types.BoolValue(true), `"groupid":"group"`, true},
		{"wrong group", types.BoolNull(), `"groupid":"other"`, true},
		{"wrong group with details", types.BoolValue(true), `"groupid":"other","agentic":{}`, true},
		{"empty identity", types.BoolValue(false), `"groupid":""`, true},
		{"null identity", types.BoolNull(), `"groupid":null`, true},
		{"numeric identity", types.BoolNull(), `"groupid":123`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := NewGroupPolicyDataSource().(*jsonDataSource)
			d.client = mockAPI(t, func(w http.ResponseWriter, r *http.Request) {
				q := r.URL.Query()
				if r.Method != "POST" || r.URL.Path != "/v1/group/policies" || q.Get("groupid") != "group" || q.Has("include_agentic_details") != tc.flag.ValueBool() || (tc.flag.ValueBool() && q.Get("include_agentic_details") != "true") {
					t.Error("incorrect request")
				}
				_, _ = io.WriteString(w, `{"error":"Success","response":{`+tc.response+`,"agentstopcode":"example-secret","policy":{"settings":{"proxypass":"example-secret"}}}}`)
			})
			var sch datasource.SchemaResponse
			d.Schema(ctx, datasource.SchemaRequest{}, &sch)
			state := tfsdk.State{Schema: sch.Schema, Raw: tftypes.NewValue(sch.Schema.Type().TerraformType(ctx), nil)}
			if diags := state.SetAttribute(ctx, pathRoot("group_id"), "group"); diags.HasError() {
				t.Fatal(diags)
			}
			if diags := state.SetAttribute(ctx, pathRoot("include_agentic_details"), tc.flag); diags.HasError() {
				t.Fatal(diags)
			}
			resp := &datasource.ReadResponse{State: state}
			d.Read(ctx, datasource.ReadRequest{Config: tfsdk.Config{Schema: sch.Schema, Raw: state.Raw}}, resp)
			if resp.Diagnostics.HasError() != tc.wantErr {
				t.Fatal(resp.Diagnostics)
			}
			var payload types.String
			if diags := resp.State.GetAttribute(ctx, pathRoot("items_json"), &payload); diags.HasError() {
				t.Fatal(diags)
			}
			if tc.wantErr {
				if !payload.IsNull() {
					t.Error("invalid policy entered state")
				}
				return
			}
			if strings.Contains(payload.ValueString(), "example-secret") || strings.Count(payload.ValueString(), "[REDACTED]") != 2 || strings.Contains(payload.ValueString(), `"agentic"`) != tc.flag.ValueBool() {
				t.Errorf("unexpected state %s", payload)
			}
		})
	}
}

func TestGroupSettingsRejectsMismatchedPolicyBeforeWrite(t *testing.T) {
	ctx := context.Background()
	r := NewGroupSettingsResource().(*groupSettingsResource)
	r.client = mockAPI(t, func(w http.ResponseWriter, req *http.Request) {
		if req.Method != "POST" || req.URL.Path != "/v1/group/policies" || req.URL.Query().Get("groupid") != "group" {
			t.Error("expected only a policy read for the requested group")
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		policy := map[string]any{
			"groupid":  "other",
			"settings": completeLiveGroupSettings(zeroGroupSettingsModel("other")),
		}
		if err := json.NewEncoder(w).Encode(map[string]any{"error": "Success", "response": policy}); err != nil {
			t.Error(err)
		}
	})

	// A valid settings payload for the wrong group would otherwise trigger a poll time write.
	model := zeroGroupSettingsModel("group")
	model.PollTime = types.Int64Value(300)
	input := tfsdk.State{Schema: groupSettingsSchema()}
	if diags := input.Set(ctx, &model); diags.HasError() {
		t.Fatal(diags)
	}
	resp := &resource.CreateResponse{State: tfsdk.State{Schema: input.Schema}}
	r.Create(ctx, resource.CreateRequest{
		Plan:   tfsdk.Plan{Schema: input.Schema, Raw: input.Raw},
		Config: tfsdk.Config{Schema: input.Schema, Raw: input.Raw},
	}, resp)
	if !resp.Diagnostics.HasError() || !strings.Contains(resp.Diagnostics[0].Detail(), "requested group ID") {
		t.Fatalf("expected a group identity error, got %v", resp.Diagnostics)
	}
}
