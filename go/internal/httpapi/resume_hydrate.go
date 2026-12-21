package httpapi

import (
	"strings"

	"opensca/go/internal/tasks"
)

// hydrateResumedRequest 在重启恢复任务时从 Go 系统配置回填落盘时被清空的凭据字段：
// 任务库（SQLite）落盘前会清空 llm_api_key 等敏感字段，而重启恢复的任务仍需这些凭据。
// 不把密钥写回 SQLite（后续 persistLocked 仍会脱敏），只在内存中的任务请求里恢复。
func hydrateResumedRequest(task *tasks.Task, systemConfig map[string]any) {
	if task == nil || task.Request == nil || systemConfig == nil {
		return
	}
	req := task.Request
	cfgString := func(key string) string {
		if v, ok := systemConfig[key].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	reqString := func(key string) string {
		if v, ok := req[key].(string); ok {
			return strings.TrimSpace(v)
		}
		return ""
	}
	if enableLLM, _ := req["enable_llm"].(bool); enableLLM {
		if reqString("llm_api_key") == "" {
			if key := cfgString("llm_api_key"); key != "" {
				req["llm_api_key"] = key
			}
		}
		if reqString("llm_endpoint") == "" {
			if ep := cfgString("llm_endpoint"); ep != "" {
				req["llm_endpoint"] = ep
			}
		}
	}
	if enableAI, _ := req["enable_ai"].(bool); enableAI && reqString("ai_model_path") == "" {
		if p := cfgString("ai_model_path"); p != "" {
			req["ai_model_path"] = p
		}
	}
}
