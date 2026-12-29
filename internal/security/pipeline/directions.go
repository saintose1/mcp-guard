package pipeline

import (
	"encoding/json"
	"strings"

	"github.com/saintose1/mcp-guard/internal/audit"
	"github.com/saintose1/mcp-guard/internal/protocol"
)

type handling uint8

const (
	reject handling = iota
	pass
	inspect
)

type profile struct {
	clientRequest, clientNotification handling
	serverRequest, serverNotification handling
	serverResult                      handling
}

// Omitted directions are rejected. Responses to server requests always use
// outbound DLP, without consuming IDs in the client request namespace.
var directions = map[string]profile{
	"initialize":                           {clientRequest: inspect, serverResult: inspect},
	"ping":                                 {clientRequest: pass, serverRequest: pass, serverResult: pass},
	"tools/list":                           {clientRequest: inspect, serverResult: inspect},
	"tools/call":                           {clientRequest: inspect, serverResult: inspect},
	"resources/list":                       {clientRequest: inspect, serverResult: inspect},
	"resources/templates/list":             {clientRequest: inspect, serverResult: inspect},
	"resources/read":                       {clientRequest: inspect, serverResult: inspect},
	"resources/subscribe":                  {clientRequest: inspect, serverResult: inspect},
	"resources/unsubscribe":                {clientRequest: inspect, serverResult: inspect},
	"prompts/get":                          {clientRequest: inspect, serverResult: inspect},
	"prompts/list":                         {clientRequest: inspect, serverResult: inspect},
	"completion/complete":                  {clientRequest: inspect, serverResult: inspect},
	"logging/setLevel":                     {clientRequest: inspect, serverResult: inspect},
	"sampling/createMessage":               {serverRequest: inspect},
	"elicitation/create":                   {serverRequest: inspect},
	"roots/list":                           {serverRequest: inspect},
	"notifications/initialized":            {clientNotification: pass},
	"notifications/cancelled":              {clientNotification: pass, serverNotification: pass},
	"notifications/progress":               {clientNotification: inspect, serverNotification: inspect},
	"notifications/roots/list_changed":     {clientNotification: inspect},
	"notifications/message":                {serverNotification: inspect},
	"notifications/tools/list_changed":     {serverNotification: inspect},
	"notifications/resources/list_changed": {serverNotification: inspect},
	"notifications/resources/updated":      {serverNotification: inspect},
	"notifications/prompts/list_changed":   {serverNotification: inspect},
}

func route(method string) profile {
	if v, ok := directions[method]; ok {
		return v
	}
	// Preserve extension methods, but inspect their contents in both directions.
	return profile{inspect, inspect, inspect, inspect, inspect}
}

func inspectionError(m *protocol.Message) *protocol.Message {
	return protocol.NewErrorResponse(m.ID, protocol.CodeInternalError, "mandatory inspection failed", nil)
}

// inspectOutbound covers extension params and client replies to server requests.
func (p *Pipeline) inspectOutbound(m *protocol.Message) (*protocol.Message, *protocol.Message) {
	if !p.cfg.DLP.Enabled {
		return m, nil
	}
	raw := m.Params
	if m.IsResponse() {
		raw = m.Result
	}
	if m.Error != nil {
		b, err := json.Marshal(m.Error)
		if err != nil {
			return inspectionError(m), nil
		}
		raw = b
	}
	if len(raw) == 0 {
		return m, nil
	}
	action := strings.ToLower(p.cfg.DLP.OutboundAction)
	out, findings, changed, err := p.dlpScanner.ScanAndRedactJSON(raw, "outbound", action == "redact")
	if err == nil && len(findings) == 0 {
		return m, nil
	}
	if err == nil && (action == "warn" || action == "redact" && changed) {
		event := "WARNED"
		if action == "redact" {
			event = "REDACTED"
			m = m.Clone()
			switch {
			case m.Error != nil:
				err = json.Unmarshal(out, m.Error)
			case m.IsResponse():
				m.Result = out
			default:
				m.Params = out
			}
		}
		if err == nil {
			p.emit(audit.Event{Server: p.serverName, Direction: "client->server", Method: m.Method, Action: event, Category: "dlp", Rule: "DLP_OUTBOUND", Severity: "high"})
			return m, nil
		}
	}
	denied := blockError(m.ID, "DLP_OUTBOUND_BLOCK", "dlp", "outbound content rejected")
	if m.IsResponse() {
		return denied, nil
	}
	if m.IsNotification() {
		return nil, nil
	}
	return nil, denied
}

func (p *Pipeline) serverCall(m *protocol.Message) *protocol.Message {
	policy := route(m.Method)
	action := policy.serverRequest
	if m.IsNotification() {
		action = policy.serverNotification
	}
	if action == reject {
		p.emit(audit.Event{Server: p.serverName, Direction: "server->client", Method: m.Method, Action: "BLOCKED", Rule: "INVALID_DIRECTION", Category: "protocol", Severity: "high"})
		return nil
	}
	if m.IsNotification() && m.Method == protocol.MethodToolsListChanged {
		p.invalidateCatalog()
	}
	if action == pass || len(m.Params) == 0 {
		return m
	}
	checked := p.handleContentResponse(&protocol.Message{ID: m.ID, Result: m.Params}, &protocol.PendingRequest{Method: m.Method}, 0)
	if checked.Error != nil {
		return nil
	}
	out := m.Clone()
	out.Params = checked.Result
	return out
}
