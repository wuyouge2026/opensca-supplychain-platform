import js from '@eslint/js'
import globals from 'globals'
import react from 'eslint-plugin-react'
import reactHooks from 'eslint-plugin-react-hooks'

/**
 * ESLint 扁平配置（ESLint 9）。
 *
 * 定位：**拦回归**，不是追求"零告警的美学"。因此：
 *  - 打开 react-hooks 两条规则（hooks 依赖漏写、条件调用 hooks 都是真 bug）；
 *  - 关掉 prop-types（纯 JS 项目没引入 prop-types）与 react-in-jsx-scope（React 17+ 自动 JSX）；
 *  - 未使用变量按错误处理，但允许 `_` 前缀（约定：故意忽略的参数/占位）。
 *
 * 未引入 import 插件做模块解析校验：ESLint 9 生态里 import 插件与 flat config 的解析器
 * 组合仍不稳定，模块解析由 `vite build` 与测试运行时兜底（构建失败即暴露）。
 */
export default [
  {
    ignores: [
      'dist/**',
      'coverage/**',
      'node_modules/**',
      'playwright-report/**',
      'test-results/**',
    ],
  },
  js.configs.recommended,
  {
    files: ['**/*.{js,jsx}'],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: 'module',
      globals: { ...globals.browser },
      parserOptions: { ecmaFeatures: { jsx: true } },
    },
    plugins: { react, 'react-hooks': reactHooks },
    settings: { react: { version: 'detect' } },
    rules: {
      ...react.configs.flat.recommended.rules,
      ...reactHooks.configs.recommended.rules,
      'react/react-in-jsx-scope': 'off',
      'react/prop-types': 'off',
      // JSX 文本里的引号/大于号不会被当 HTML 解析（不存在注入面），只是可读性偏好
      'react/no-unescaped-entities': 'off',
      'no-unused-vars': ['error', { argsIgnorePattern: '^_', varsIgnorePattern: '^_' }],
    },
  },
  {
    // 测试与配置脚本跑在 Node 环境，且 vitest 的 describe/it/expect 是全局的
    files: ['**/*.test.{js,jsx}', 'src/test/**/*.{js,jsx}', '*.config.js', 'scripts/**/*.mjs'],
    languageOptions: {
      globals: {
        ...globals.node,
        describe: 'readonly',
        it: 'readonly',
        test: 'readonly',
        expect: 'readonly',
        vi: 'readonly',
        beforeEach: 'readonly',
        afterEach: 'readonly',
        beforeAll: 'readonly',
        afterAll: 'readonly',
      },
    },
  },
]
