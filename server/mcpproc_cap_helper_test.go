package server

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/db"
	actool "github.com/Autumn-27/norma/tool"
)

func stdioMCP(name, cmd string) *db.MCPServer {
	return &db.MCPServer{Name: name, Transport: "stdio", Command: cmd, Enabled: true}
}

type stubClient struct{}

func (stubClient) Tools(context.Context) ([]actool.CoreTool, error) { return nil, nil }
func (stubClient) Close() error                                     { return nil }

func mcpServerForTest(name, cmd string, args ...string) *db.MCPServer {
	raw, _ := json.Marshal(args)
	return &db.MCPServer{Name: name, Transport: "stdio", Command: cmd, Args: json.RawMessage(raw), Enabled: true}
}
