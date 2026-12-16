package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
)

// Only these server-owned projections can supply rows to the compliance tool.
// Membership has no org_id of its own. Both ends must belong to this tenant.
type auditSource struct{ query, fields, clock string }

var auditSources = map[string]auditSource{
	"audit_logs":          {"SELECT id,event_id,org_id,actor_email,action,resource_type,resource_id,status,ip_address,user_agent,country_code,session_id,request_id,metadata,created_at FROM audit.audit_logs WHERE org_id=$1", "id event_id actor_email action resource_type resource_id status ip_address country_code session_id request_id", "created_at"},
	"users":               {"SELECT id,org_id,email,concat_ws(' ',first_name,last_name) AS display_name,is_active,created_at,last_login_at FROM identity.users WHERE org_id=$1", "id email display_name is_active", "created_at"},
	"groups":              {"SELECT id,org_id,name FROM identity.groups WHERE org_id=$1", "id name", ""},
	"roles":               {"SELECT id,org_id,name FROM identity.roles WHERE org_id=$1", "id name", ""},
	"group_members":       {"SELECT m.group_id,m.user_id FROM identity.group_members m JOIN identity.groups g ON g.id=m.group_id JOIN identity.users u ON u.id=m.user_id WHERE g.org_id=$1 AND u.org_id=$1", "group_id user_id", ""},
	"user_roles":          {"SELECT m.user_id,m.role_id,u.org_id FROM identity.user_roles m JOIN identity.roles r ON r.id=m.role_id JOIN identity.users u ON u.id=m.user_id WHERE r.org_id=$1 AND u.org_id=$1", "user_id role_id", ""},
	"pam_sessions":        {"SELECT id,org_id,user_id,access_request_id AS request_id,started_at,ended_at FROM identity.pam_sessions WHERE org_id=$1", "id user_id request_id", "started_at"},
	"pam_access_requests": {"SELECT id,org_id,requester_id AS user_id,resource_type,resource_name,status,approved_by,created_at,expires_at FROM identity.pam_access_requests WHERE org_id=$1", "id user_id resource_type resource_name status approved_by", "created_at"},
}

type auditPlan struct {
	statement string
	args      []any
}

func compileAuditPlan(input []byte, org uuid.UUID) (auditPlan, error) {
	var q struct {
		Dataset string            `json:"dataset"`
		Filters map[string]string `json:"filters"`
		Count   bool              `json:"count"`
		Group   string            `json:"group_by"`
		Since   *time.Time        `json:"since"`
	}
	invalid := errors.New("invalid audit selection")
	d := json.NewDecoder(bytes.NewReader(input))
	d.DisallowUnknownFields()
	if org == uuid.Nil || len(input) > 8192 || d.Decode(&q) != nil || d.Decode(new(any)) != io.EOF {
		return auditPlan{}, invalid
	}
	src, ok := auditSources[q.Dataset]
	if !ok || len(q.Filters) > 6 {
		return auditPlan{}, invalid
	}
	fields := strings.Fields(src.fields)
	projection, order := "*", ""
	if src.clock != "" {
		order = " ORDER BY " + src.clock + " DESC,id"
	}
	if q.Group != "" {
		if !slices.Contains(fields, q.Group) {
			return auditPlan{}, invalid
		}
		projection = pgx.Identifier{q.Group}.Sanitize() + ",count(*) AS total"
		order = " GROUP BY 1 ORDER BY 2 DESC,1"
	} else if q.Count {
		projection = "count(*) AS total"
		order = ""
	}
	statement := "SELECT " + projection + " FROM (" + src.query + ") AS scoped WHERE true"
	args := []any{org}
	if q.Since != nil {
		if src.clock == "" {
			return auditPlan{}, invalid
		}
		statement += " AND " + src.clock + ">=$2"
		args = append(args, *q.Since)
	}
	for _, field := range fields {
		if value, ok := q.Filters[field]; ok {
			if len(value) > 512 {
				return auditPlan{}, invalid
			}
			args = append(args, value)
			statement += " AND " + pgx.Identifier{field}.Sanitize() + "::text=$" + strconv.Itoa(len(args))
			delete(q.Filters, field)
		}
	}
	if len(q.Filters) > 0 {
		return auditPlan{}, invalid
	}
	return auditPlan{statement + order + " LIMIT 200", args}, nil
}
