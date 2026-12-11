rule agent_runtime_artifacts {
  meta:
    description = "Detects AI coding agent runtime strings, MCP JSON-RPC traffic, and credential markers in process memory"
    scope = "471-ai-agent-memory-forensics-exercise"

  strings:
    $c1 = ".claude/file-history/" ascii wide
    $c2 = "CLAUDE.md" ascii wide
    $c3 = "--continue" ascii wide
    $m1 = "\"jsonrpc\":\"2.0\"" ascii wide
    $m2 = "tools/call" ascii wide
    $m3 = "\"tool_use\"" ascii wide
    $k1 = "sk-ant-" ascii wide
    $k2 = "ANTHROPIC_API_KEY" ascii wide
    $k3 = "OPENAI_API_KEY" ascii wide

  condition:
    any of ($c*) or ($m1 and $m2) or $m3 or any of ($k*)
}
