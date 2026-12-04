package core

import (
	"net/http"
	"strconv"
)

// ComputerFilter selects the same computers in the registry and in its exports.
type ComputerFilter struct {
	Search, Department, Group, Status string
	ByDepartment                      bool
}

func ReadComputerFilter(c *Ctx) (ComputerFilter, error) {
	filter := ComputerFilter{Search: Truncate(c.Query("q"), 200), Department: c.Query("department"), Group: c.Query("group"), Status: c.Query("status")}
	department, limited, err := DepartmentScope(c.Tx, c.User)
	if err != nil {
		return filter, err
	}
	if limited {
		if filter.Department != "" && filter.Department != department {
			return filter, Fail(http.StatusForbidden, "Нет доступа к запрошенному подразделению")
		}
		filter.Department = department
	}
	filter.ByDepartment = filter.Department != "" || limited
	return filter, nil
}

// Load computes current statuses before applying a row limit. A limit of zero means the complete selection.
func (f ComputerFilter) Load(t *Tx, offlineSeconds, limit int) ([]Endpoint, error) {
	where, args := "WHERE "+Computers, []any{}
	if f.Search != "" {
		where += " AND " + Like("hostname", f.Search, &args)
	}
	if f.ByDepartment {
		where += " AND department=?"
		args = append(args, f.Department)
	}
	if f.Group != "" {
		where += ` AND (id IN (SELECT m.endpoint_id FROM endpoint_group_members m JOIN endpoint_groups g ON g.id=m.group_id WHERE g.name=?) OR "group"=?)`
		args = append(args, f.Group, f.Group)
	}
	where += " ORDER BY last_seen DESC, id DESC"
	if f.Status == "" && limit > 0 {
		where += " LIMIT " + strconv.Itoa(limit)
	}
	endpoints, err := LoadEndpoints(t, where, args...)
	if err != nil || f.Status == "" {
		return endpoints, err
	}
	matched := endpoints[:0]
	for i := range endpoints {
		if EndpointStatus(&endpoints[i], offlineSeconds) == f.Status {
			matched = append(matched, endpoints[i])
			if limit > 0 && len(matched) == limit {
				break
			}
		}
	}
	return matched, nil
}
