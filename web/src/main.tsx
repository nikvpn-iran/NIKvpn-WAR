import React from 'react'
import ReactDOM from 'react-dom/client'
import '@fontsource/vazirmatn/400.css'
import '@fontsource/vazirmatn/500.css'
import '@fontsource/vazirmatn/600.css'
import '@fontsource/vazirmatn/700.css'
import './styles.css'
import { App } from './App'
import { WorkspaceProvider } from './workspace'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <WorkspaceProvider><App /></WorkspaceProvider>
  </React.StrictMode>,
)
