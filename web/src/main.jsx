import React from 'react'
import ReactDOM from 'react-dom/client'
import { BrowserRouter } from 'react-router-dom'
import App from './App'
import { I18nProvider } from './lib/i18n'
import './styles/theme.css'

// Provider 编排顺序：I18nProvider 在最外层（语言切换影响所有文案，包括将来
// 布局/组件里的 t()），BrowserRouter 在内层（i18n 本身不依赖路由）。
ReactDOM.createRoot(document.getElementById('root')).render(
  <React.StrictMode>
    <I18nProvider>
      <BrowserRouter>
        <App />
      </BrowserRouter>
    </I18nProvider>
  </React.StrictMode>,
)
