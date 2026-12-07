package client

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"time"
)

type application struct {
	CategoryID    string `json:"categoryid,omitempty"`
	SubcategoryID string `json:"subcategoryid,omitempty"`
	ApplicationID string `json:"applicationid"`
	Name          string `json:"name"`
	Version       string `json:"version"`
}

type category struct {
	CategoryID    string     `json:"categoryid"`
	Name          string     `json:"name"`
	Subcategories []category `json:"subcategories"`
}

type baseline struct {
	BaselineID string `json:"baselineid"`
	Name       string `json:"name"`
}

type blocklist struct {
	BlocklistID string `json:"blocklistid"`
	Name        string `json:"name"`
	Audit       any    `json:"audit"`
	AuditMode   any    `json:"auditmode"`
}

type group struct {
	GroupID string `json:"groupid"`
	Name    string `json:"name"`
	Parent  string `json:"parent"`
	Hidden  int    `json:"hidden"`
}

type Agent struct {
	AgentID       string `json:"agentid"`
	ClientVersion string `json:"clientversion"`
	Domain        string `json:"domain"`
	FreeSpace     string `json:"freespace"`
	GroupID       string `json:"groupid"`
	Hostname      string `json:"hostname"`
	IP            string `json:"ip"`
	LocalIP       string `json:"localip"`
	LastCheckin   string `json:"lastcheckin"`
	OS            string `json:"os"`
	PolicyVersion string `json:"policyversion"`
	Status        any    `json:"status"`
	Username      string `json:"username"`
}

// Airlock may return a null list when there are no matches. A missing key
// indicates an incomplete response and must not remove resources from state.
func postList[T any](ctx context.Context, c *Client, path string, params url.Values, body any, key string) ([]T, error) {
	var response map[string]json.RawMessage
	if err := c.Post(ctx, path, params, body, &response); err != nil {
		return nil, err
	}
	raw, ok := response[key]
	if !ok {
		return nil, fmt.Errorf("airlock: POST %s omitted %s", path, key)
	}
	var items []T
	if err := json.Unmarshal(raw, &items); err != nil {
		return nil, fmt.Errorf("airlock: decode %s in %s: %w", key, path, err)
	}
	return items, nil
}

func (c *Client) ListApplications(ctx context.Context) ([]Named, error) {
	list, err := postList[application](ctx, c, "/v1/application", nil, nil, "applications")
	if err != nil {
		return nil, err
	}
	items := make([]Named, 0, len(list))
	for _, a := range list {
		attrs := map[string]string{"version": a.Version}
		if a.SubcategoryID != "" {
			attrs["category_id"] = a.SubcategoryID
		} else if a.CategoryID != "" {
			attrs["category_id"] = a.CategoryID
		}
		items = append(items, Named{ID: a.ApplicationID, Name: a.Name, Attrs: attrs})
	}
	return sortedInventory(items)
}

func (c *Client) CreateApplication(ctx context.Context, name, version, categoryID string) (string, error) {
	before, err := c.ListApplications(ctx)
	if err != nil {
		return "", err
	}
	var out struct {
		ApplicationID string `json:"applicationid"`
	}
	if err := c.post(ctx, "/v1/application/new", Values("name", name, "version", version, "categoryid", categoryID), nil, &out, true); err != nil {
		return "", err
	}
	if out.ApplicationID != "" {
		return out.ApplicationID, nil
	}
	items, err := c.ListApplications(ctx)
	if err != nil {
		return "", err
	}
	return createdNamedID(before, items, name, map[string]string{"version": version})
}
func (c *Client) DeleteApplication(ctx context.Context, id string) error {
	return c.deleteAndWait(ctx, "/v1/application/delete", "applicationid", id, c.ListApplications)
}

func (c *Client) ListApplicationCategories(ctx context.Context) ([]Named, error) {
	return c.listApplicationCategories(ctx, "")
}

func (c *Client) listApplicationCategories(ctx context.Context, deletingID string) ([]Named, error) {
	list, err := postList[category](ctx, c, "/v1/application/categories", nil, nil, "categories")
	if err != nil {
		return nil, err
	}
	var items []Named
	var walk func(category, string)
	walk = func(cat category, parent string) {
		items = append(items, Named{ID: cat.CategoryID, Name: cat.Name, Attrs: map[string]string{"parent_category_id": parent}})
		for _, sub := range cat.Subcategories {
			walk(sub, cat.CategoryID)
		}
	}
	for _, cat := range list {
		if deletingID != "" && cat.CategoryID == deletingID && cat.Subcategories == nil {
			return nil, fmt.Errorf("airlock: cannot verify the subcategories of the category to delete")
		}
		walk(cat, "")
	}
	return sortedInventory(items)
}
func (c *Client) CreateApplicationCategory(ctx context.Context, name, parentID string) (string, error) {
	before, err := c.ListApplicationCategories(ctx)
	if err != nil {
		return "", err
	}
	var out struct {
		SubcategoryID string `json:"subcategoryid"`
	}
	if err := c.post(ctx, "/v1/application/categories/new", Values("name", name, "categoryid", parentID), nil, &out, true); err != nil {
		return "", err
	}
	if out.SubcategoryID != "" {
		return out.SubcategoryID, nil
	}
	items, err := c.ListApplicationCategories(ctx)
	if err != nil {
		return "", err
	}
	return createdNamedID(before, items, name, map[string]string{"parent_category_id": parentID})
}
func (c *Client) DeleteApplicationCategory(ctx context.Context, id string) error {
	categories, err := c.listApplicationCategories(ctx, id)
	if err != nil {
		return err
	}
	if _, present := FindByID(categories, id); !present {
		return nil
	}
	for _, category := range categories {
		if category.Attrs["parent_category_id"] == id {
			return fmt.Errorf("airlock: deleting this category would also delete its subcategories")
		}
	}
	apps, err := c.ListApplications(ctx)
	if err != nil {
		return err
	}
	for _, app := range apps {
		switch app.Attrs["category_id"] {
		case "":
			return fmt.Errorf("airlock: application listing omitted category provenance; cannot verify that the category is empty")
		case id:
			return fmt.Errorf("airlock: deleting this category would also delete an allowlist")
		}
	}
	return c.deleteAndWait(ctx, "/v1/application/categories/delete", "categoryid", id, c.ListApplicationCategories)
}

func (c *Client) ListBaselines(ctx context.Context) ([]Named, error) {
	list, err := postList[baseline](ctx, c, "/v1/baseline", nil, nil, "baselines")
	if err != nil {
		return nil, err
	}
	items := make([]Named, 0, len(list))
	for _, b := range list {
		items = append(items, Named{ID: b.BaselineID, Name: b.Name})
	}
	return sortedInventory(items)
}
func (c *Client) CreateBaseline(ctx context.Context, name string) (string, error) {
	before, err := c.ListBaselines(ctx)
	if err != nil {
		return "", err
	}
	var out struct {
		BaselineID string `json:"baselineid"`
	}
	if err := c.post(ctx, "/v1/baseline/new", Values("name", name), nil, &out, true); err != nil {
		return "", err
	}
	if out.BaselineID != "" {
		return out.BaselineID, nil
	}
	items, err := c.ListBaselines(ctx)
	if err != nil {
		return "", err
	}
	return createdNamedID(before, items, name, nil)
}
func (c *Client) DeleteBaseline(ctx context.Context, id string) error {
	return c.deleteAndWait(ctx, "/v1/baseline/delete", "baselineid", id, c.ListBaselines)
}

func (c *Client) ListBlocklists(ctx context.Context) ([]Named, error) {
	list, err := postList[blocklist](ctx, c, "/v1/blocklist", nil, nil, "blocklists")
	if err != nil {
		return nil, err
	}
	items := make([]Named, 0, len(list))
	for _, b := range list {
		items = append(items, Named{ID: b.BlocklistID, Name: b.Name})
	}
	return sortedInventory(items)
}
func (c *Client) CreateBlocklist(ctx context.Context, name string) (string, error) {
	before, err := c.ListBlocklists(ctx)
	if err != nil {
		return "", err
	}
	var out struct {
		BlocklistID string `json:"blocklistid"`
	}
	if err := c.post(ctx, "/v1/blocklist/new", Values("name", name), nil, &out, true); err != nil {
		return "", err
	}
	if out.BlocklistID != "" {
		return out.BlocklistID, nil
	}
	items, err := c.ListBlocklists(ctx)
	if err != nil {
		return "", err
	}
	return createdNamedID(before, items, name, nil)
}
func (c *Client) DeleteBlocklist(ctx context.Context, id string) error {
	return c.deleteAndWait(ctx, "/v1/blocklist/delete", "blocklistid", id, c.ListBlocklists)
}

func (c *Client) ListGroups(ctx context.Context) ([]Named, error) {
	list, err := postList[group](ctx, c, "/v1/group", nil, nil, "groups")
	if err != nil {
		return nil, err
	}
	items := make([]Named, 0, len(list))
	for _, g := range list {
		items = append(items, Named{ID: g.GroupID, Name: g.Name, Attrs: map[string]string{"parent": g.Parent, "hidden": IntString(int64(g.Hidden))}})
	}
	return sortedInventory(items)
}
func (c *Client) CreateGroup(ctx context.Context, name, parent string, hidden bool) (string, error) {
	before, err := c.ListGroups(ctx)
	if err != nil {
		return "", err
	}
	if err := c.Post(ctx, "/v1/group/new", Values("name", name, "parent", parent, "hidden", BoolInt(hidden)), nil, nil); err != nil {
		return "", err
	}
	items, err := c.ListGroups(ctx)
	if err != nil {
		return "", err
	}
	return createdNamedID(before, items, name, map[string]string{"parent": parent, "hidden": BoolInt(hidden)})
}
func (c *Client) DeleteGroup(ctx context.Context, id string) error {
	return c.Post(ctx, "/v1/group/remove", Values("groupid", id), nil, nil)
}

func (c *Client) ListAgents(ctx context.Context) ([]Named, error) {
	agents, err := c.FindAgents(ctx, nil)
	if err != nil {
		return nil, err
	}
	items := make([]Named, 0, len(agents))
	for _, a := range agents {
		items = append(items, a.Named())
	}
	return sortedInventory(items)
}

func (c *Client) FindAgents(ctx context.Context, params url.Values) ([]Agent, error) {
	return postList[Agent](ctx, c, "/v1/agent/find", params, nil, "agents")
}

func (c *Client) GetAgent(ctx context.Context, agentID string) (Agent, bool, error) {
	agents, err := c.FindAgents(ctx, Values("agentid", agentID))
	if err != nil {
		return Agent{}, false, err
	}
	for _, agent := range agents {
		if agent.AgentID == agentID {
			return agent, true, nil
		}
	}
	return Agent{}, false, nil
}

func (a Agent) Named() Named {
	return Named{ID: a.AgentID, Name: a.Hostname, Attrs: map[string]string{
		"clientversion": a.ClientVersion,
		"domain":        a.Domain,
		"groupid":       a.GroupID,
		"ip":            a.IP,
		"localip":       a.LocalIP,
		"lastcheckin":   a.LastCheckin,
		"os":            a.OS,
		"policyversion": a.PolicyVersion,
		"status":        fmt.Sprint(a.Status),
		"username":      a.Username,
	}}
}

func createdNamedID(before, after []Named, name string, attrs map[string]string) (string, error) {
	beforeIDs := make(map[string]struct{}, len(before))
	for _, item := range before {
		beforeIDs[item.ID] = struct{}{}
	}
	var matches []Named
	for _, item := range after {
		if _, existed := beforeIDs[item.ID]; existed {
			continue
		}
		if item.Name != name {
			continue
		}
		if !namedAttrsMatch(item, attrs) {
			continue
		}
		matches = append(matches, item)
	}
	switch len(matches) {
	case 0:
		return "", nil
	case 1:
		return matches[0].ID, nil
	default:
		return "", fmt.Errorf("airlock: create returned ambiguous results for %q", name)
	}
}

func namedAttrsMatch(item Named, attrs map[string]string) bool {
	for key, want := range attrs {
		if want == "" {
			continue
		}
		if item.Attrs[key] != want {
			return false
		}
	}
	return true
}

// Acknowledgement can precede deletion. Only retry the inventory read.
func (c *Client) deleteAndWait(ctx context.Context, path, key, id string, list func(context.Context) ([]Named, error)) error {
	if err := c.Post(ctx, path, Values(key, id), nil, nil); err != nil {
		return err
	}
	err := c.waitForInventory(ctx, func(ctx context.Context) (bool, error) {
		items, err := list(ctx)
		if err != nil {
			return false, err
		}
		_, present := FindByID(items, id)
		return !present, nil
	})
	if err != nil {
		return fmt.Errorf("airlock: deletion acknowledged but removal was not confirmed by the inventory: %w", err)
	}
	return nil
}

func (c *Client) waitForInventory(ctx context.Context, check func(context.Context) (bool, error)) error {
	ctx, cancel := context.WithTimeout(ctx, c.httpClient.Timeout)
	defer cancel()
	for {
		done, err := check(ctx)
		if done || err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
