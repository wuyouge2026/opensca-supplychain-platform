-- V5 回滚：移除 AI Copilot 对话历史（先删子表以满足外键约束）。
DROP TABLE IF EXISTS copilot_message;

DROP TABLE IF EXISTS copilot_conversation;
