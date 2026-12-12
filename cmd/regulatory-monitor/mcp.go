package main

// mcp.go implements a minimal JSON-RPC 2.0 STDIO MCP server exposing the
// clavex_regulatory_* tools.
//
// Protocol: https://spec.modelcontextprotocol.io/specification/2024-11-05/
//
// Each line on stdin is a JSON-RPC 2.0 request object.
// Each response is written as a single line on stdout.
// Log messages go to stderr (zerolog).
//
// Tools exposed:
//   - clavex_regulatory_check_now     — trigger an immediate full check cycle
//   - clavex_regulatory_latest_report — return the latest analysis report for a source
//   - clavex_regulatory_source_status — return polling status for all sources

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/clavex-eu/clavex/internal/regulatory"
	"github.com/rs/zerolog/log"
)

// ── JSON-RPC 2.0 types ────────────────────────────────────────────────────────

type jsonRPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type jsonRPCResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  interface{}     `json:"result,omitempty"`
	Error   *jsonRPCError   `json:"error,omitempty"`
}

type jsonRPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// ── MCP protocol types ────────────────────────────────────────────────────────

type mcpServerInfo struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

type mcpCapabilities struct {
	Tools *mcpToolsCapability `json:"tools,omitempty"`
}

type mcpToolsCapability struct {
	ListChanged bool `json:"listChanged"`
}

type mcpInitializeResult struct {
	ProtocolVersion string          `json:"protocolVersion"`
	ServerInfo      mcpServerInfo   `json:"serverInfo"`
	Capabilities    mcpCapabilities `json:"capabilities"`
}

type mcpTool struct {
	Name        string      `json:"name"`
	Description string      `json:"description"`
	InputSchema interface{} `json:"inputSchema"`
}

type mcpToolsListResult struct {
	Tools []mcpTool `json:"tools"`
}

type mcpCallToolResult struct {
	Content []mcpTextContent `json:"content"`
	IsError bool             `json:"isError,omitempty"`
}

type mcpTextContent struct {
	Type string `json:"type"`
	Text string `json:"text"`
}

// ── Tool catalogue ────────────────────────────────────────────────────────────

var tools = []mcpTool{
	{
		Name:        "clavex_regulatory_check_now",
		Description: "Trigger an immediate check of all monitored regulatory specification sources (EUDIW ARF, OID4VCI, OID4VP, eIDAS 2.0, AgID SPID/CIE). Claude analyses any changes and produces actionable Clavex impact reports.",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	},
	{
		Name:        "clavex_regulatory_latest_report",
		Description: "Return the most recent Claude-generated impact report for a specific regulatory specification source. Includes section-level findings with affected Clavex files and recommended actions.",
		InputSchema: map[string]interface{}{
			"type": "object",
			"properties": map[string]interface{}{
				"source_key": map[string]interface{}{
					"type":        "string",
					"description": "Source identifier, e.g. eudiw-arf, oid4vci-spec, oid4vp-spec, sd-jwt-vc-spec, eidas2-eur-lex, agid-spid-rules, agid-cie-rules",
				},
			},
			"required": []string{"source_key"},
		},
	},
	{
		Name:        "clavex_regulatory_source_status",
		Description: "Return the polling status of all monitored specification sources: last checked timestamp, last changed timestamp, and current version reference.",
		InputSchema: map[string]interface{}{
			"type":       "object",
			"properties": map[string]interface{}{},
		},
	},
}

// ── Server entry point ────────────────────────────────────────────────────────

func runMCPServer(ctx context.Context, monitor *regulatory.Monitor, stateRepo *regulatory.StateRepository) {
	enc := json.NewEncoder(os.Stdout)
	scanner := bufio.NewScanner(os.Stdin)

	for scanner.Scan() {
		line := scanner.Bytes()
		var req jsonRPCRequest
		if err := json.Unmarshal(line, &req); err != nil {
			log.Warn().Err(err).Msg("mcp: malformed request")
			continue
		}

		resp := handleMCPRequest(ctx, req, monitor, stateRepo)
		//nolint:misspell // MCP "initialized" notification — do not write a response. 
		if req.Method == "initialized" { //nolint:misspell
			continue
		}
		if err := enc.Encode(resp); err != nil {
			log.Error().Err(err).Msg("mcp: encode response")
		}
	}
}

func handleMCPRequest(ctx context.Context, req jsonRPCRequest, monitor *regulatory.Monitor, stateRepo *regulatory.StateRepository) jsonRPCResponse {
	switch req.Method {
	case "initialize": //nolint:misspell
		return ok(req.ID, mcpInitializeResult{
			ProtocolVersion: "2024-11-05",
			ServerInfo:      mcpServerInfo{Name: "clavex-regulatory-monitor", Version: "1.0.0"},
			Capabilities:    mcpCapabilities{Tools: &mcpToolsCapability{}},
		})

	case "initialized": //nolint:misspell
		// Notification — no response needed. Return a sentinel that the caller ignores.
		return jsonRPCResponse{}

	case "tools/list":
		return ok(req.ID, mcpToolsListResult{Tools: tools})

	case "tools/call":
		return handleToolCall(ctx, req, monitor, stateRepo)

	case "ping":
		return ok(req.ID, map[string]interface{}{})

	default:
		return errResp(req.ID, -32601, fmt.Sprintf("method not found: %s", req.Method))
	}
}

func handleToolCall(ctx context.Context, req jsonRPCRequest, monitor *regulatory.Monitor, stateRepo *regulatory.StateRepository) jsonRPCResponse {
	var params struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &params); err != nil {
		return errResp(req.ID, -32602, "invalid params: "+err.Error())
	}

	switch params.Name {
	case "clavex_regulatory_check_now":
		monitor.RunOnce(ctx)
		return ok(req.ID, mcpCallToolResult{
			Content: []mcpTextContent{{Type: "text", Text: "Regulatory check cycle complete. New reports (if any) are available via clavex_regulatory_latest_report."}},
		})

	case "clavex_regulatory_latest_report":
		sourceKey, _ := params.Arguments["source_key"].(string)
		if sourceKey == "" {
			return ok(req.ID, mcpCallToolResult{
				IsError: true,
				Content: []mcpTextContent{{Type: "text", Text: "source_key is required"}},
			})
		}
		rep, err := stateRepo.LatestReport(ctx, sourceKey)
		if err != nil {
			return ok(req.ID, mcpCallToolResult{
				IsError: true,
				Content: []mcpTextContent{{Type: "text", Text: "error fetching report: " + err.Error()}},
			})
		}
		text := regulatory.FormatMCPResponse(rep)
		return ok(req.ID, mcpCallToolResult{
			Content: []mcpTextContent{{Type: "text", Text: text}},
		})

	case "clavex_regulatory_source_status":
		states, err := stateRepo.AllSourceStates(ctx)
		if err != nil {
			return ok(req.ID, mcpCallToolResult{
				IsError: true,
				Content: []mcpTextContent{{Type: "text", Text: "error fetching status: " + err.Error()}},
			})
		}
		var sb string
		sb = "Regulatory Monitor — Source Status\n\n"
		if len(states) == 0 {
			sb += "No sources have been checked yet. Run clavex_regulatory_check_now to initialise."
		} else {
			for _, st := range states {
				sb += regulatory.FormatStatusLine(st) + "\n"
			}
		}
		return ok(req.ID, mcpCallToolResult{
			Content: []mcpTextContent{{Type: "text", Text: sb}},
		})

	default:
		return ok(req.ID, mcpCallToolResult{
			IsError: true,
			Content: []mcpTextContent{{Type: "text", Text: fmt.Sprintf("unknown tool: %s", params.Name)}},
		})
	}
}

// ── Helpers ───────────────────────────────────────────────────────────────────

func ok(id json.RawMessage, result interface{}) jsonRPCResponse {
	return jsonRPCResponse{JSONRPC: "2.0", ID: id, Result: result}
}

func errResp(id json.RawMessage, code int, msg string) jsonRPCResponse {
	return jsonRPCResponse{JSONRPC: "2.0", ID: id, Error: &jsonRPCError{Code: code, Message: msg}}
}
