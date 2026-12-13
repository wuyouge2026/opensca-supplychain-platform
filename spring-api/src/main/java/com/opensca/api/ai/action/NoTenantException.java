package com.opensca.api.ai.action;

/**
 * 会话缺少租户上下文时的专用异常。
 *
 * <p>为什么不是直接抛 {@link IllegalStateException}：动作提案的调用方（chat 接线）
 * 需要把「无租户」翻译成一句用户能看懂的答复，而把**其它**状态异常继续当服务端错误。
 * 共用一个宽泛类型会让两者混在一起——前者变成答复，后者也变成答复，真实的状态 bug
 * 就被吞掉了。继承 {@link IllegalStateException} 保持既有 catch 的兼容性。
 */
public class NoTenantException extends IllegalStateException {

  public NoTenantException(String message) {
    super(message);
  }
}
