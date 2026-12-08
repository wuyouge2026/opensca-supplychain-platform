/**
 * 国际化基础设施（阶段 C）——蓝本：CyberStrikeAI 参考前端 lib/i18n.jsx。
 *
 * 设计决策（2026-12-08，与确认的"稳"方案一致）：
 * - 只建基础设施 + 示范点，**不**把 45 个业务页面的 3266 处中文一次性换成 t()。
 *   全量迁移会牵动 140 处测试断言与 808 处 mock 中文，收益（当前用户全为中文）
 *   远小于回归风险。后续翻译某个页面时，把文案换成 useT() 即可逐页接入。
 * - 词条走**静态 import** 而不是参考版的 fetch：本仓库构建产物由 nginx 伺服静态目录，
 *   没有"从后端伺服 i18n JSON"的既有设施；import 让 vite 把词条打进产物，
 *   离线/内网部署零额外请求（与项目"离线优先"原则一致）。
 * - 中文是主词条源（现网文案即中文），en-US 只维护已翻译的键；缺失键三级回退
 *   当前语言 → zh-CN → 传入的 fallback，保证任何时刻界面都不出现裸键名。
 */

import { createContext, useCallback, useContext, useEffect, useMemo, useState } from 'react';
import zhCN from '../i18n/zh-CN.json';
import enUS from '../i18n/en-US.json';

export const LANGUAGES = [
  { id: 'zh-CN', label: '简体中文' },
  { id: 'en-US', label: 'English' },
];

const STORAGE_KEY = 'opensca_lang';
const DEFAULT_LANG = 'zh-CN';
/** 三级回退链：当前语言 → 中文 → 调用方 fallback。 */
const CHAIN = { 'zh-CN': ['zh-CN'], 'en-US': ['en-US', 'zh-CN'] };
const BUNDLES = { 'zh-CN': zhCN, 'en-US': enUS };

export function detectLanguage() {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored && LANGUAGES.some((item) => item.id === stored)) return stored;
  } catch { /* storage unavailable */ }
  const nav = String(navigator.language || '').toLowerCase();
  return nav.startsWith('en') ? 'en-US' : DEFAULT_LANG;
}

/** 按点分路径取词条：nav.scans → bundles['zh-CN'].nav.scans。 */
function lookup(bundle, key) {
  if (!bundle) return undefined;
  let node = bundle;
  for (const part of String(key).split('.')) {
    if (node === null || typeof node !== 'object') return undefined;
    node = node[part];
  }
  return typeof node === 'string' ? node : undefined;
}

/** {{name}} 插值；缺失变量保留原占位符，便于发现词条问题。 */
function interpolate(template, vars) {
  if (!vars) return template;
  return template.replace(/\{\{\s*(\w+)\s*\}\}/g, (match, name) =>
    (vars[name] === undefined ? match : String(vars[name])));
}

const I18nContext = createContext({
  lang: DEFAULT_LANG,
  t: (key, vars, fallback) => fallback ?? key ?? '',
  setLanguage: () => {},
});

export function I18nProvider({ children }) {
  const [lang, setLang] = useState(detectLanguage);

  useEffect(() => {
    document.documentElement.lang = lang.replace(/-.*/, '');
    try { localStorage.setItem(STORAGE_KEY, lang); } catch { /* ignore */ }
  }, [lang]);

  const t = useCallback((key, vars, fallback) => {
    if (!key) return fallback ?? '';
    const chain = CHAIN[lang] || CHAIN[DEFAULT_LANG];
    for (const bundleLang of chain) {
      const value = lookup(BUNDLES[bundleLang], key);
      if (value !== undefined) return interpolate(value, vars);
    }
    return fallback ?? key;
  }, [lang]);

  const setLanguage = useCallback((next) => {
    if (!next || next === lang || !BUNDLES[next]) return;
    setLang(next);
  }, [lang]);

  const value = useMemo(() => ({ lang, t, setLanguage }), [lang, t, setLanguage]);
  return <I18nContext.Provider value={value}>{children}</I18nContext.Provider>;
}

export function useI18n() {
  return useContext(I18nContext);
}

/** 便捷取词 hook：const t = useT(); t('nav.scans', null, '扫描中心') */
export function useT() {
  return useContext(I18nContext).t;
}
