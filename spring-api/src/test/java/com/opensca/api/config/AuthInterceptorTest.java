package com.opensca.api.config;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

/**
 * 逐动作管理员规则的匹配测试。
 *
 * <p>为什么单独测匹配逻辑：这条规则决定"谁能导入检查表"，错一位就是把管理员动作放给普通用户，
 * 或者把只读接口锁死。构造拦截器要三个依赖（AuthService/AppProperties/ObjectMapper），
 * 而匹配本身与它们无关，因此抽成静态方法直接测。
 */
class AuthInterceptorTest {

  @Test
  void 模板导入的预览与入库都限管理员() {
    assertThat(AuthInterceptor.isAdminAction("POST", "/api/checklist/templates/import/preview")).isTrue();
    assertThat(AuthInterceptor.isAdminAction("POST", "/api/checklist/templates/import/commit")).isTrue();
  }

  @Test
  void 版本发布用真实路径也能命中() {
    // 这条是用真机验证逮到的：最初我把前缀写成 /api/checklist/versions，
    // 而实际路径是 /api/checklist/templates/versions/{id}/release —— 拦截器规则成了死代码，
    // 403 是靠服务层的第二道校验挡下的（双保险救了场，但规则本身没生效）。
    assertThat(AuthInterceptor.isAdminAction(
        "POST", "/api/checklist/templates/versions/9/release")).isTrue();
    assertThat(AuthInterceptor.isAdminAction(
        "POST", "/api/checklist/templates/versions")).isTrue();
  }

  @Test
  void 只读接口对登录用户开放() {
    // 设计 §4.2：模板/版本的读取是登录用户权限，不能被这条规则顺手锁死
    assertThat(AuthInterceptor.isAdminAction("GET", "/api/checklist/templates")).isFalse();
    assertThat(AuthInterceptor.isAdminAction("GET", "/api/checklist/facts")).isFalse();
    assertThat(AuthInterceptor.isAdminAction("GET", "/api/checklist/templates/import/preview")).isFalse();
  }

  @Test
  void 同路径的其它方法不受限() {
    assertThat(AuthInterceptor.isAdminAction("PUT", "/api/checklist/templates/import")).isFalse();
  }

  @Test
  void 方法大小写不敏感() {
    assertThat(AuthInterceptor.isAdminAction("post", "/api/checklist/templates/import/commit")).isTrue();
  }

  @Test
  void 不误伤其它前缀() {
    assertThat(AuthInterceptor.isAdminAction("POST", "/api/scans")).isFalse();
    assertThat(AuthInterceptor.isAdminAction("POST", "/api/checklist/assessments/1/autofill")).isFalse();
  }

  @Test
  void 脏输入不抛异常() {
    assertThat(AuthInterceptor.isAdminAction(null, null)).isFalse();
    assertThat(AuthInterceptor.isAdminAction("POST", null)).isFalse();
    assertThat(AuthInterceptor.isAdminAction(null, "/api/checklist/templates/import")).isFalse();
  }
}