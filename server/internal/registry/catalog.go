package registry

import (
	"regexp"
	"sort"

	"universitydlp/internal/core"
)

// agentVersions lists every version the server knows of: reported by devices, uploaded as a release or set as the target.
func agentVersions(c *core.Ctx) (any, error) {
	t := c.Tx
	target, err := core.TargetVersion(t)
	if err != nil {
		return nil, err
	}
	installed, err := counts(t, "SELECT agent_version, count(*) FROM endpoints WHERE registered=? GROUP BY agent_version", true)
	if err != nil {
		return nil, err
	}
	// Only the two columns: a release row also carries the whole installation package.
	type release struct {
		Version string `db:"version"`
		Enabled bool   `db:"enabled"`
	}
	releases, err := core.Select[release](t, "SELECT version, enabled FROM agent_releases")
	if err != nil {
		return nil, err
	}
	noted, err := core.Select[core.AgentVersion](t, "SELECT * FROM agent_versions")
	if err != nil {
		return nil, err
	}
	all := map[string]bool{target: true}
	rollout, uploaded := map[string]bool{}, map[string]bool{}
	for _, item := range releases {
		all[item.Version], uploaded[item.Version], rollout[item.Version] = true, true, item.Enabled
	}
	known := map[string]*core.AgentVersion{}
	for i := range noted {
		all[noted[i].Version], known[noted[i].Version] = true, &noted[i]
	}
	for version := range installed {
		all[version] = true
	}
	delete(all, "")
	versions := core.Keys(all)
	sort.SliceStable(versions, func(i, j int) bool {
		if order := core.CompareVersions(versions[i], versions[j]); order != 0 {
			return order > 0
		}
		return versions[i] > versions[j]
	})
	rows := []core.M{}
	for _, version := range versions {
		status := "newer"
		if version == target {
			status = "target"
		} else if core.CompareVersions(version, target) < 0 {
			status = "outdated"
		}
		row := core.M{"version": version, "status": status, "endpoints": installed[version], "release_uploaded": uploaded[version],
			"release_rollout": rollout[version], "first_seen": nil, "notes": ""}
		if entry := known[version]; entry != nil {
			row["first_seen"], row["notes"] = entry.FirstSeen, entry.Notes
		}
		rows = append(rows, row)
	}
	return core.M{"target": target, "versions": rows}, nil
}

// Three numbers separated by dots; digits of any script, as the validation of release 0.5.0 accepted them.
var versionShape = regexp.MustCompile(`^\p{Nd}+\.\p{Nd}+\.\p{Nd}+$`)

func setTargetVersion(c *core.Ctx) (any, error) {
	var body struct {
		Version string `json:"version"`
	}
	if err := c.Bind(&body); err != nil {
		return nil, err
	}
	var v core.Check
	v.Len("version", body.Version, 0, 50)
	v.Pattern("version", body.Version, versionShape)
	if err := v.Err(); err != nil {
		return nil, err
	}
	before, err := core.TargetVersion(c.Tx)
	if err != nil {
		return nil, err
	}
	if err := core.SetTargetVersion(c.Tx, body.Version); err != nil {
		return nil, err
	}
	if err := c.Audit(c.User.Username, "agent.target_version_changed", body.Version, core.M{"before": before}); err != nil {
		return nil, err
	}
	return core.M{"target": body.Version, "note": "Версии ниже целевой считаются устаревшими в реестре и отчётах."}, nil
}

// roles is the role catalogue: what each role may do and how many accounts hold it.
func roles(c *core.Ctx) (any, error) {
	t := c.Tx
	permissions, err := core.Select[core.PermissionRow](t, "SELECT * FROM permissions")
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, permission := range permissions {
		names[permission.ID] = permission.Name
	}
	type grant struct {
		RoleID       string `db:"role_id"`
		PermissionID string `db:"permission_id"`
	}
	grants, err := core.Select[grant](t, "SELECT role_id, permission_id FROM role_permissions")
	if err != nil {
		return nil, err
	}
	granted := map[string][]string{}
	for _, item := range grants {
		granted[item.RoleID] = append(granted[item.RoleID], item.PermissionID)
	}
	holders, err := counts(t, "SELECT role_id, count(*) FROM user_roles GROUP BY role_id")
	if err != nil {
		return nil, err
	}
	catalog, err := core.Select[core.Role](t, "SELECT * FROM roles ORDER BY id")
	if err != nil {
		return nil, err
	}
	out := []core.M{}
	for _, role := range catalog {
		allowed := []core.M{}
		for _, id := range sorted(granted[role.ID]) {
			name, known := names[id]
			if !known {
				name = id
			}
			allowed = append(allowed, core.M{"id": id, "name": name})
		}
		out = append(out, core.M{"id": role.ID, "name": role.Name, "users": holders[role.ID], "permissions": allowed})
	}
	return out, nil
}
