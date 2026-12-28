package core

import (
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

// The API described in OpenAPI (ТЗ, AP-01). The document is made from the route table of the running server, so it
// lists every route that exists and nothing that does not: GET /api/v1/openapi.json. Every route names how a caller
// proves who it is (the session of the console, the token of an external system, the token of an agent) and the right
// it needs. The data the integrations depend on — events, incidents, the batch of events of an agent or a collector,
// the error — are described as schemas; the contract tests check live answers against them.

type routeInfo struct {
	method, path, operation, module string
	auth                            Auth
}

// routeName is the name of the handler, the name of the operation in the document.
func routeName(handler Handler) (string, string) {
	full := runtime.FuncForPC(reflect.ValueOf(handler).Pointer()).Name()
	module := ""
	if slash := strings.LastIndex(full, "/"); slash >= 0 {
		full = full[slash+1:]
	}
	if dot := strings.Index(full, "."); dot >= 0 {
		module, full = full[:dot], full[dot+1:]
	}
	// An inline handler is named after its module and place: «register.func3».
	full = strings.NewReplacer(".func", "_", ".", "_").Replace(full)
	return module, full
}

var pathParameter = regexp.MustCompile(`\{([a-z_]+)\}`)

var notWord = regexp.MustCompile(`[^A-Za-z0-9]+`)

// operationID is unique per route: the method and the path, «get_api_v1_events».
func operationID(method, path string) string {
	return strings.ToLower(method) + "_" + strings.Trim(notWord.ReplaceAllString(strings.ReplaceAll(path, "{", "by_"), "_"), "_")
}

// schemas are the data the integrations rely on.
var schemas = M{
	"Error": M{"type": "object", "required": []string{"detail"}, "properties": M{"detail": M{}}},
	"Event": M{"type": "object", "required": []string{"id", "endpoint_id", "event_type", "occurred_at", "received_at", "severity", "outcome", "enforcement_status", "details", "matches"},
		"properties": M{
			"id": M{"type": "string"}, "endpoint_id": M{"type": "string"}, "event_type": M{"type": "string"},
			"occurred_at": M{"type": "string"}, "received_at": M{"type": "string"}, "username": M{"type": "string"},
			"severity":           M{"type": "string", "enum": []string{"low", "medium", "high", "critical"}},
			"outcome":            M{"type": "string"},
			"enforcement_status": M{"type": "string", "enum": EnforcementStatuses},
			"details":            M{"type": "object"}, "matches": M{"type": "array", "items": M{"type": "object"}},
			"hostname": M{"type": "string"}, "department": M{"type": "string"},
		}},
	"EventList": M{"type": "object", "required": []string{"items", "total"}, "properties": M{
		"items": M{"type": "array", "items": M{"$ref": "#/components/schemas/Event"}}, "total": M{"type": "integer"}}},
	"FileHistory": M{"type": "object", "required": []string{"sha256", "items", "total", "devices", "accounts"}, "properties": M{
		"sha256": M{"type": "string", "pattern": "^[0-9a-f]{64}$"}, "items": M{"type": "array", "items": M{"$ref": "#/components/schemas/Event"}},
		"total": M{"type": "integer"}, "devices": M{"type": "integer"}, "accounts": M{"type": "integer"}}},
	"Incident": M{"type": "object", "required": []string{"id", "number", "title", "endpoint_id", "policy_id", "severity", "status", "created_at"},
		"properties": M{
			"id": M{"type": "string"}, "number": M{"type": "string"}, "title": M{"type": "string"}, "endpoint_id": M{"type": "string"},
			"policy_id": M{"type": "string"}, "severity": M{"type": "string", "enum": []string{"low", "medium", "high", "critical"}},
			"status":   M{"type": "string", "enum": []string{"new", "assigned", "investigating", "waiting", "confirmed", "false_positive", "closed"}},
			"assignee": M{"type": "string"}, "created_at": M{"type": "string"}, "updated_at": M{"type": "string"}, "resolution": M{"type": "string"},
			"event_ids": M{"type": "array", "items": M{"type": "string"}}, "history": M{"type": "array", "items": M{"type": "object"}},
			"hostname": M{"type": "string"}, "department": M{"type": "string"}, "username": M{"type": "string"},
			// The card of one incident: a page of its events, the newest first (events_offset, events_limit), and their number.
			"events": M{"type": "array", "items": M{"$ref": "#/components/schemas/Event"}}, "events_total": M{"type": "integer"},
		}},
	"EventBatch": M{"type": "object", "required": []string{"events"}, "properties": M{
		"events": M{"type": "array", "minItems": 1, "maxItems": 100, "items": M{"type": "object", "required": []string{"event_id", "event_type", "occurred_at"},
			"properties": M{"event_id": M{"type": "string", "format": "uuid"}, "event_type": M{"type": "string"}, "occurred_at": M{"type": "string"},
				"username": M{"type": "string"}, "details": M{"type": "object"}}}}}},
	"AgentUninstallRequest": M{"type": "object", "properties": M{
		"minutes": M{"type": "integer", "minimum": 0, "maximum": 43200, "default": 43200, "description": "Сколько минут команда ждёт компьютер; 0 отменяет ожидающую команду"},
		"reason":  M{"type": "string", "maxLength": 500, "description": "Основание для журнала аудита"}}},
	"AgentUninstallState": M{"type": "object", "required": []string{"uninstall_allowed_until", "uninstall_claimed_at", "removal_state"}, "properties": M{
		"removal_state": M{"type": "string", "enum": []string{RemovalNone, RemovalWaiting, RemovalNeedsUpdate, RemovalUnsupported, RemovalRunning, RemovalDone, RemovalFailed},
			"description": "Ход удаления: ждёт компьютер, сначала нужно обновление, агент не поддерживает удаление, выполняется, агент удалён, агент остался на связи"},
		"uninstall_allowed_until": M{"type": "string", "description": "Срок действия ожидающей команды или пустая строка"},
		"uninstall_claimed_at":    M{"type": "string", "description": "Время приёма команды агентом или пустая строка"}}},
	"AgentUninstallClaim": M{"type": "object", "maxProperties": 0},
	"AgentUninstallAuthorization": M{"type": "object", "required": []string{"authorized"}, "properties": M{
		"authorized": M{"const": true}}},
}

// bodies names the schemas of the requests and answers of the routes the integrations use.
var bodies = map[string][2]string{
	"POST /api/v1/endpoints/{endpoint_id}/allow-uninstall":            {"AgentUninstallRequest", "AgentUninstallState"},
	"POST /api/v1/agents/uninstall/claim":                             {"AgentUninstallClaim", "AgentUninstallAuthorization"},
	"GET /api/v1/events":                                              {"", "EventList"},
	"GET /api/v1/file-history":                                        {"", "FileHistory"},
	"GET /api/v1/incidents":                                           {"", "#array:Incident"},
	"GET /api/v1/incidents/{incident_id}":                             {"", "Incident"},
	"POST /api/v1/agents/events:batch":                                {"EventBatch", ""},
	"POST /api/v1/integrations/{integration_id}/events/{endpoint_id}": {"EventBatch", ""},
}

func ref(name string) M {
	if item, isArray := strings.CutPrefix(name, "#array:"); isArray {
		return M{"type": "array", "items": M{"$ref": "#/components/schemas/" + item}}
	}
	return M{"$ref": "#/components/schemas/" + name}
}

// OpenAPI is the description of the API of this server.
func (a *App) OpenAPI() M {
	a.mu.Lock()
	routes := append([]routeInfo(nil), a.routes...)
	a.mu.Unlock()
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].path != routes[j].path {
			return routes[i].path < routes[j].path
		}
		return routes[i].method < routes[j].method
	})
	paths := M{}
	for _, route := range routes {
		if strings.HasPrefix(route.path, "/api/v1/_test/") {
			continue // switches of the tests exist only on a test server
		}
		operation := M{"operationId": operationID(route.method, route.path), "x-handler": route.module + "." + route.operation,
			"tags": []string{route.module}, "summary": route.method + " " + route.path,
			"responses": M{
				"200": M{"description": "Успешный ответ", "content": M{"application/json": M{"schema": M{}}}},
				"401": M{"description": "Не выполнен вход или недействителен токен", "content": M{"application/json": M{"schema": ref("Error")}}},
				"403": M{"description": "Нет права", "content": M{"application/json": M{"schema": ref("Error")}}},
				"422": M{"description": "Неверные данные запроса", "content": M{"application/json": M{"schema": ref("Error")}}},
			}}
		switch route.auth.kind {
		case 0:
			operation["security"] = []M{}
		case 1:
			operation["security"] = []M{{"session": []string{}}}
		case 2:
			operation["security"] = []M{{"session": []string{}}, {"apiToken": []string{}}}
			operation["x-permission"] = route.auth.permission
		case 3:
			operation["security"] = []M{{"agentToken": []string{}}}
		case 4:
			operation["security"] = []M{{"session": []string{}}}
			operation["x-permission"] = route.auth.permission
		}
		parameters := []M{}
		for _, match := range pathParameter.FindAllStringSubmatch(route.path, -1) {
			parameters = append(parameters, M{"name": match[1], "in": "path", "required": true, "schema": M{"type": "string"}})
		}
		if route.path == "/api/v1/file-history" {
			parameters = append(parameters,
				M{"name": "hash", "in": "query", "required": true, "schema": M{"type": "string", "pattern": "^[0-9a-fA-F]{64}$"}},
				M{"name": "offset", "in": "query", "schema": M{"type": "integer", "minimum": 0, "default": 0}},
				M{"name": "limit", "in": "query", "schema": M{"type": "integer", "minimum": 1, "maximum": 200, "default": 50}})
		}
		if route.path == "/api/v1/operations/behavior" || route.path == "/api/v1/operations/coverage-map" {
			pageSize := 50
			if route.path == "/api/v1/operations/behavior" {
				parameters = append(parameters, M{"name": "view", "in": "query", "schema": M{"type": "string", "enum": []string{"all", "anomaly", "gradual", "learning"}, "default": "all"}})
			} else {
				pageSize = 25
				operation["x-permissions-required"] = []string{"audit", "read"}
				parameters = append(parameters,
					M{"name": "channel", "in": "query", "schema": M{"type": "string", "enum": PolicyChannels()}},
					M{"name": "state", "in": "query", "schema": M{"type": "string", "enum": []string{"confirmed", "partial", "missing", "external", "offline", "disabled", "idle", "unassigned"}}})
			}
			parameters = append(parameters,
				M{"name": "q", "in": "query", "schema": M{"type": "string"}},
				M{"name": "offset", "in": "query", "schema": M{"type": "integer", "minimum": 0, "default": 0}},
				M{"name": "limit", "in": "query", "schema": M{"type": "integer", "minimum": 1, "maximum": 100, "default": pageSize}})
		}
		if len(parameters) > 0 {
			operation["parameters"] = parameters
		}
		known := bodies[route.method+" "+route.path]
		if route.method == "POST" || route.method == "PUT" || route.method == "PATCH" {
			schema := M{"type": "object"}
			if known[0] != "" {
				schema = ref(known[0])
			}
			operation["requestBody"] = M{"content": M{"application/json": M{"schema": schema}}}
		}
		if known[1] != "" {
			operation["responses"].(M)["200"] = M{"description": "Успешный ответ", "content": M{"application/json": M{"schema": ref(known[1])}}}
		}
		item, _ := paths[route.path].(M)
		if item == nil {
			item = M{}
			paths[route.path] = item
		}
		item[strings.ToLower(route.method)] = operation
	}
	return M{
		"openapi": "3.1.0",
		"info": M{"title": "University DLP", "version": Version,
			"description": "API сервера University DLP. Версия API — в пути (/api/v1). Консоль работает по сессии; внешние системы — по токену API (заголовок Authorization: Bearer dlpapi_…), выдаваемому в «Пользователи и роли → Внешние системы» с выбранными правами; агенты — по своему токену. Документ строится по таблице маршрутов работающего сервера."},
		"servers": []M{{"url": "/"}},
		"paths":   paths,
		"components": M{
			"schemas": schemas,
			"securitySchemes": M{
				"session":    M{"type": "apiKey", "in": "cookie", "name": SessionCookie, "description": "Сессия консоли после входа"},
				"apiToken":   M{"type": "http", "scheme": "bearer", "description": "Токен внешней системы (dlpapi_…), выданный в «Пользователи и роли → Внешние системы»; права — те, что ему даны"},
				"agentToken": M{"type": "http", "scheme": "bearer", "description": "Токен агента, полученный при регистрации компьютера"},
			},
		},
	}
}
