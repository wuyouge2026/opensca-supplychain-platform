package com.opensca.api.permission;

import java.lang.annotation.ElementType;
import java.lang.annotation.Retention;
import java.lang.annotation.RetentionPolicy;
import java.lang.annotation.Target;

/**
 * 标记一个端点所需的动作权限（如 {@code finding:review}）。
 *
 * <p>由拦截器统一读取并判定，控制器里不再散落权限 if。权限串必须与 {@code permission.code}
 * 的种子值逐字一致：写错等于要求一个不存在的权限，除 ADMIN 外全员被拒，因此不要手写自由文本。
 */
@Retention(RetentionPolicy.RUNTIME)
@Target(ElementType.METHOD)
public @interface RequirePermission {

  /** 所需权限串，对应 {@code permission.code}。 */
  String value();
}
