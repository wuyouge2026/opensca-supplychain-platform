package com.opensca.api.finding;

import java.util.List;

/**
 * 风险中心服务端分页搜索响应（GET /api/findings/search）。
 *
 * <p>分页口径（契约，前后端必须一致）：
 * <ul>
 *   <li>{@code page} 从 1 开始；请求 &lt; 1 或缺省时按 1 处理；</li>
 *   <li>{@code pageSize} 缺省 20、下限 1、**上限 200 —— 超出按 200 夹取**（选择夹取而非 400：
 *       风险中心只是展示页，夹取让前端旧代码在调大 pageSize 时拿到「最多 200 条」而不是报错）；
 *   <li>{@code page} 超出末页时 {@code items} 为空列表、{@code total} 保留真实总数（不打 400）。</li>
 * </ul>
 *
 * @param items 当前页发现（含复核/复测时间线，与列表端点形状一致）
 * @param total 过滤后的总条数（与 WHERE 共享，分页数学的锚点）
 * @param page 本次实际生效的页码（归一化后）
 * @param pageSize 本次实际生效的每页条数（归一化后）
 */
public record FindingSearchDto(List<FindingDto> items, long total, int page, int pageSize) {}
