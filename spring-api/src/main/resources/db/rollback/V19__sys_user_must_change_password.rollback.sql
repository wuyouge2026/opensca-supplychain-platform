-- V11 回滚（手工执行）：撤销首登强制改密标记

ALTER TABLE sys_user DROP COLUMN must_change_password;
