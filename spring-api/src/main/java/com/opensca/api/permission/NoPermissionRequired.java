package com.opensca.api.permission;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 标记端点「已评估、不需要动作权限」。
 *
 * <p>这是给覆盖测试的显式声明，不是绕过鉴权的开关：写端点要么带 {@link RequirePermission}，
 * 要么带本注解，覆盖测试据此把「有人忘了加注解」（静默漏洞）与「确实不需要权限」区分开，
 * 登录之类本就公开的端点也不必被硬塞一个用不上的权限串。
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.METHOD)
public @interface NoPermissionRequired {}
