package console

import (
	"encoding/json"
	"net/http"
	"strconv"

	"universitydlp/internal/core"
)

func policyJSON(p *core.Policy) core.M {
	return core.PolicyJSON(p.ID, p.Name, p.Status, p.Version, p.Config, p.UpdatedAt)
}

func listPolicies(c *core.Ctx) (any, error) {
	publications, err := core.Select[core.Publication](c.Tx, "SELECT * FROM policy_publications WHERE enabled=?", true)
	if err != nil {
		return nil, err
	}
	published := map[string]*core.Publication{}
	for i := range publications {
		published[publications[i].PolicyID] = &publications[i]
	}
	assignments, err := core.Select[core.PolicyAssignment](c.Tx, "SELECT * FROM policy_assignments")
	if err != nil {
		return nil, err
	}
	scope := map[string][]core.M{}
	for _, a := range assignments {
		scope[a.PolicyID] = append(scope[a.PolicyID], core.M{"target_type": a.TargetType, "target": a.Target, "version": a.Version})
	}
	policies, err := core.Select[core.Policy](c.Tx, "SELECT * FROM policies WHERE id NOT IN (?, ?) ORDER BY updated_at DESC", core.DefenderPolicyID, core.RansomwarePolicyID)
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for i := range policies {
		item := policyJSON(&policies[i])
		item["published_version"], item["published_effective_from"], item["assignments"] = nil, "", []core.M{}
		if publication := published[policies[i].ID]; publication != nil {
			item["published_version"] = publication.Version
			item["published_effective_from"] = core.ParsePolicy(publication.Config).EffectiveFrom
		}
		if rows := scope[policies[i].ID]; rows != nil {
			item["assignments"] = rows
		}
		out = append(out, item)
	}
	return out, nil
}

func createPolicy(c *core.Ctx) (any, error) {
	config, err := core.BindPolicy(c.Body)
	if err != nil {
		return nil, err
	}
	if err := core.CheckContentSetReference(c.Tx, &config); err != nil {
		return nil, err
	}
	policy := core.Policy{ID: core.UID(), Name: config.Name, Status: "draft", Version: 1, Config: core.ToJSON(config), UpdatedAt: core.Now()}
	if err := core.Insert(c.Tx, "policies", &policy); err != nil {
		return nil, err
	}
	if err := core.Insert(c.Tx, "policy_versions", &core.PolicyVersion{ID: core.UID(), PolicyID: policy.ID, Version: 1, Config: policy.Config, Author: c.User.Username, CreatedAt: core.Now()}); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "policy.created", policy.ID, nil); err != nil {
		return nil, err
	}
	return core.Created(policyJSON(&policy)), nil
}

func lockedPolicy(c *core.Ctx) (*core.Policy, error) {
	id := c.Param("policy_id")
	if id == core.DefenderPolicyID || id == core.RansomwarePolicyID {
		return nil, nil
	}
	return core.Get[core.Policy](c.Tx, "SELECT * FROM policies WHERE id=?"+c.Tx.ForUpdate(), id)
}

// saveVersion stores the policy as a new draft version.
func saveVersion(c *core.Ctx, policy *core.Policy) error {
	policy.Version++
	policy.Status, policy.UpdatedAt = "draft", core.Now()
	if err := core.Update(c.Tx, "policies", policy); err != nil {
		return err
	}
	return core.Insert(c.Tx, "policy_versions", &core.PolicyVersion{ID: core.UID(), PolicyID: policy.ID, Version: policy.Version, Config: policy.Config, Author: c.User.Username, CreatedAt: core.Now()})
}

func editPolicy(c *core.Ctx) (any, error) {
	if c.Query("expected_version") == "" {
		return nil, &core.Error{Status: 422, Detail: []core.M{{"loc": []string{"query", "expected_version"}, "msg": "Field required", "type": "missing"}}}
	}
	expected, err := c.QueryInt("expected_version", 0)
	if err != nil {
		return nil, err
	}
	config, err := core.BindPolicy(c.Body)
	if err != nil {
		return nil, err
	}
	if err := core.CheckContentSetReference(c.Tx, &config); err != nil {
		return nil, err
	}
	policy, err := lockedPolicy(c)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, core.NotFound()
	}
	if expected != policy.Version {
		return nil, core.Fail(http.StatusConflict, "Политика уже изменена. Обновите страницу.")
	}
	policy.Name, policy.Config = config.Name, core.ToJSON(config)
	if err := saveVersion(c, policy); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "policy.updated", policy.ID, core.M{"version": policy.Version}); err != nil {
		return nil, err
	}
	return policyJSON(policy), nil
}

func policyStatus(c *core.Ctx) (any, error) {
	id := c.Param("policy_id")
	if id == core.DefenderPolicyID || id == core.RansomwarePolicyID {
		return nil, core.NotFound()
	}
	var body struct {
		Status string `json:"status"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.OneOf("status", body.Status, "active", "paused", "archived")
	if err := v.Err(); err != nil {
		return nil, err
	}
	t := c.Tx
	policy, err := core.Get[core.Policy](t, "SELECT * FROM policies WHERE id=?", id)
	if err != nil {
		return nil, err
	}
	if policy == nil {
		return nil, core.NotFound()
	}
	config := core.ParsePolicy(policy.Config)
	if body.Status == "active" {
		reason, err := core.BlockPublishError(t, &config)
		if err != nil {
			return nil, err
		}
		if reason != "" {
			return nil, core.Fail(http.StatusUnprocessableEntity, reason)
		}
		if config.Severity == "critical" || config.Mode == "block" || config.Mode == "approval" {
			// An explicit confirmation of this very version before it can block or raise critical incidents. Any
			// administrator, its author included, may give it: duties are not separated (decision of the owner).
			reviewed, err := core.Scalar[string](t, "SELECT id FROM policy_reviews WHERE policy_id=? AND version=?", policy.ID, policy.Version)
			if err != nil {
				return nil, err
			}
			if reviewed == "" {
				return nil, core.Fail(http.StatusUnprocessableEntity, "Критическую или блокирующую политику сначала подтвердите: проверьте эту версию и нажмите «Подтвердить»")
			}
		}
		others, err := core.ActivePolicies(t, true)
		if err != nil {
			return nil, err
		}
		for i := range others {
			if others[i].ID != policy.ID && config.SameRule(&others[i].Config) {
				return nil, core.Fail(http.StatusConflict, "Совпадает с активной политикой: "+others[i].Name)
			}
		}
		if err := core.Publish(t, policy, c.User.Username); err != nil {
			return nil, err
		}
	} else {
		if _, err := t.Exec("UPDATE policy_publications SET enabled=? WHERE policy_id=?", false, policy.ID); err != nil {
			return nil, err
		}
		if err := core.ReplaceAssignments(t, policy.ID, 0, nil); err != nil {
			return nil, err
		}
	}
	policy.Status, policy.UpdatedAt = body.Status, core.Now()
	if _, err := t.Exec("UPDATE policies SET status=?, updated_at=? WHERE id=?", policy.Status, policy.UpdatedAt, policy.ID); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "policy."+body.Status, policy.ID, nil); err != nil {
		return nil, err
	}
	return policyJSON(policy), nil
}

func policyVersions(c *core.Ctx) (any, error) {
	versions, err := core.Select[core.PolicyVersion](c.Tx, "SELECT * FROM policy_versions WHERE policy_id=? ORDER BY version DESC", c.Param("policy_id"))
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, version := range versions {
		out = append(out, core.M{"version": version.Version, "config": version.Config.Map(), "author": version.Author, "created_at": version.CreatedAt})
	}
	return out, nil
}

func rollbackPolicy(c *core.Ctx) (any, error) {
	number, err := strconv.Atoi(c.Param("version"))
	if err != nil {
		return nil, &core.Error{Status: 422, Detail: []core.M{{"loc": []string{"path", "version"}, "msg": "Input should be a valid integer", "type": "int_parsing"}}}
	}
	policy, err := lockedPolicy(c)
	if err != nil {
		return nil, err
	}
	source, err := core.Get[core.PolicyVersion](c.Tx, "SELECT * FROM policy_versions WHERE policy_id=? AND version=?", c.Param("policy_id"), number)
	if err != nil {
		return nil, err
	}
	if policy == nil || source == nil {
		return nil, core.NotFound()
	}
	policy.Config, policy.Name = source.Config, core.ParsePolicy(source.Config).Name
	if err := saveVersion(c, policy); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "policy.rollback", policy.ID, core.M{"source_version": number, "new_version": policy.Version}); err != nil {
		return nil, err
	}
	return policyJSON(policy), nil
}

// testPolicy tries a rule that is not saved yet on a sample event and shows which devices it would cover.
func testPolicy(c *core.Ctx) (any, error) {
	var body struct {
		Policy    json.RawMessage `json:"policy"`
		EventType *string         `json:"event_type"`
		Details   core.M          `json:"details"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	if body.Policy == nil || body.EventType == nil {
		return nil, core.Invalid("policy", "Поле обязательно")
	}
	var v core.Check
	v.Len("event_type", *body.EventType, 0, 100)
	if err := v.Err(); err != nil {
		return nil, err
	}
	config, err := core.BindPolicy(body.Policy)
	if err != nil {
		return nil, err
	}
	if body.Details == nil {
		body.Details = core.M{}
	}
	result := core.Evaluate(&config, *body.EventType, body.Details, false)
	endpoints, err := core.LoadEndpoints(c.Tx, "WHERE "+core.Computers)
	if err != nil {
		return nil, err
	}
	scope := []string{}
	for i := range endpoints {
		if core.Assigned(&config, &endpoints[i]) {
			scope = append(scope, endpoints[i].Hostname)
		}
	}
	result["scope"] = scope
	return result, nil
}

// policyTemplates lists the ready-made policies and what became of each on this installation.
func policyTemplates(c *core.Ctx) (any, error) {
	return core.PolicyTemplateStates(c.Tx)
}

// applyPolicyTemplates publishes the ready-made policies that were never applied here: all, or the keys named.
func applyPolicyTemplates(c *core.Ctx) (any, error) {
	var body struct {
		Keys []string `json:"keys"`
	}
	if len(c.Body) > 0 {
		if err := c.Bind(&body); err != nil {
			return nil, err
		}
	}
	var v core.Check
	v.Max("keys", len(body.Keys), 50)
	if err := v.Err(); err != nil {
		return nil, err
	}
	published, err := core.ApplyPolicyTemplates(c.Tx, c.User.Username, body.Keys)
	if err != nil {
		return nil, err
	}
	states, err := core.PolicyTemplateStates(c.Tx)
	if err != nil {
		return nil, err
	}
	return core.M{"published": published, "templates": states}, nil
}
