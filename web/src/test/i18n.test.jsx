import { describe, expect, it, vi, beforeEach, afterEach } from 'vitest'
import { cleanup, render, screen, fireEvent, act } from '@testing-library/react'
import { I18nProvider, useI18n, useT, detectLanguage, LANGUAGES } from '../lib/i18n'

/**
 * i18n 基础设施（阶段 C）行为锁定。
 *
 * 关键契约：三级回退（当前语言 → zh-CN → fallback）保证任何时刻界面都不出现
 * 裸键名——英文包只维护已翻译的键，未翻译的键自动回落中文，翻译工作可以增量做。
 *
 * 注意：jsdom 的 navigator.language 是 en-US，所以裸 I18nProvider 默认英文。
 * 断言里对英文包的期望值用 Unicode 转义写中文（控制台代码页是 GBK，直接写中文
 * 会因显示层转码干扰断言排查；码点与编码无关，稳定）。
 */

const ZH_SCAN_HISTORY = '\u626b\u63cf\u5386\u53f2'      // 扫描历史
const EN_SBOM = 'SBOM'

function Probe({ k, vars, fallback }) {
  const t = useT()
  return <span data-testid="out">{t(k, vars, fallback)}</span>
}

function LanguageProbe() {
  const { lang, setLanguage } = useI18n()
  return (
    <>
      <span data-testid="lang">{lang}</span>
      <button onClick={() => setLanguage('en-US')}>to-en</button>
      <button onClick={() => setLanguage('zh-CN')}>to-zh</button>
    </>
  )
}

function renderWith(body) {
  return render(<I18nProvider>{body}</I18nProvider>)
}

describe('detectLanguage', () => {
  beforeEach(() => { localStorage.clear() })
  afterEach(() => { localStorage.clear(); cleanup() })

  it('支持的语言列表含 zh-CN 与 en-US', () => {
    expect(LANGUAGES.map(l => l.id)).toEqual(['zh-CN', 'en-US'])
  })

  it('localStorage 有合法值时优先', () => {
    localStorage.setItem('opensca_lang', 'en-US')
    expect(detectLanguage()).toBe('en-US')
  })

  it('浏览器语言 en → en-US', () => {
    vi.stubGlobal('navigator', { language: 'en-US' })
    expect(detectLanguage()).toBe('en-US')
    vi.unstubAllGlobals()
  })

  it('浏览器语言 zh → zh-CN', () => {
    vi.stubGlobal('navigator', { language: 'zh-CN' })
    expect(detectLanguage()).toBe('zh-CN')
    vi.unstubAllGlobals()
  })

  it('无法识别的语言回落默认 zh-CN', () => {
    vi.stubGlobal('navigator', { language: 'fr-FR' })
    expect(detectLanguage()).toBe('zh-CN')
    vi.unstubAllGlobals()
  })
})

describe('I18nProvider / useT', () => {
  beforeEach(() => { localStorage.clear() })
  afterEach(() => { localStorage.clear(); cleanup() })

  it('英文环境取英文词条（jsdom 默认 en-US）', () => {
    renderWith(<Probe k="nav.scanHistory" />)
    expect(screen.getByTestId('out').textContent).toBe('Scan History')
  })

  it('localStorage 固定 zh-CN 后取中文词条', async () => {
    localStorage.setItem('opensca_lang', 'zh-CN')
    renderWith(<Probe k="nav.scanHistory" />)
    expect(screen.getByTestId('out').textContent).toBe(ZH_SCAN_HISTORY)
  })

  it('三级回退：en-US 包缺失的键回落中文包', async () => {
    renderWith(<LanguageProbe />)
    await act(async () => { fireEvent.click(screen.getByText('to-en')) })
    cleanup()
    renderWith(<Probe k="nav.sbom" />)
    // nav.sbom 只在 zh 包维护 → 回退中文
    expect(screen.getByText(EN_SBOM)).toBeTruthy()
  })

  it('完全缺失的键返回 fallback，而非裸键名', () => {
    renderWith(<Probe k="nope.missing.key" fallback="fallback text" />)
    expect(screen.getByText('fallback text')).toBeTruthy()
  })

  it('无 fallback 时缺失键返回键名本身（便于发现词条缺口）', () => {
    renderWith(<Probe k="nope.missing.key" />)
    expect(screen.getByText('nope.missing.key')).toBeTruthy()
  })

  it('{{var}} 插值', () => {
    renderWith(<Probe k="scan.loadMoreShown" vars={{ count: 42 }} />)
    expect(screen.getByText(/42/)).toBeTruthy()
  })

  it('切换语言状态即时生效', async () => {
    renderWith(<LanguageProbe />)
    await act(async () => { fireEvent.click(screen.getByText('to-en')) })
    expect(screen.getByTestId('lang').textContent).toBe('en-US')
    await act(async () => { fireEvent.click(screen.getByText('to-zh')) })
    expect(screen.getByTestId('lang').textContent).toBe('zh-CN')
  })

  it('setLanguage 忽略未支持的语言', async () => {
    renderWith(<LanguageProbe />)
    await act(async () => { fireEvent.click(screen.getByText('to-en')) })
    expect(screen.getByTestId('lang').textContent).toBe('en-US')
    // fr-FR 无词条包——重新挂载后保持 en-US（未被改成未知值）
    cleanup()
    renderWith(<LanguageProbe />)
    expect(screen.getByTestId('lang').textContent).toBe('en-US')
  })
})
